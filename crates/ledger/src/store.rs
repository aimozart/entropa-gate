//! The append-only ledger store: a shared core with a file-backed and an in-memory front.

use crate::{Kind, LedgerError, OwnerRules};
use entropa_core::anchor::{AnyCheckpoint, CheckpointV2, CheckpointV3};
use entropa_core::key_read::{open_lock, open_regular, HeldLock};
use entropa_core::merkle::{leaf_hash, node_hash, Hash};
use entropa_core::transparency_log::{decode_record, Checkpoint};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const MAX_RECORD_BYTES: usize = 64 * 1024;
const MAX_WITNESS_BYTES: usize = 64 * 1024;

/// An append-only ledger store: records, checkpoints and witness statements. There is no way to
/// change or remove what was written.
pub trait LedgerStore {
    /// Append a record (the bytes of a log record); returns its index. A version 2 record is refused, and so is every record after one:
    /// those go through [`FileStore::append_version_2`], which asks the owner's rules.
    fn append(&mut self, record: &[u8]) -> Result<usize, LedgerError>;
    /// Number of records.
    fn len(&self) -> usize;
    /// True when there are no records.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// The record at `index`.
    fn record(&self, index: usize) -> Option<Vec<u8>>;
    /// Store a signed checkpoint. It must cover no more records than exist, match the Merkle root
    /// of exactly that prefix, and not be smaller than the previous checkpoint.
    fn put_checkpoint(&mut self, cp: &Checkpoint) -> Result<(), LedgerError>;
    /// All checkpoints, oldest first.
    fn checkpoints(&self) -> Vec<Checkpoint>;
    /// Store a signed v2 checkpoint (counter and chain link). Same rules as [`Self::put_checkpoint`], plus: the counter is the previous v2 counter plus one (1 for the first), `prev` is the chain digest of the previous v2 checkpoint (zero for the first), and no v1 checkpoint may follow.
    fn put_checkpoint_v2(&mut self, cp: &CheckpointV2) -> Result<(), LedgerError>;
    /// All checkpoints of either kind, oldest first. (A v2 checkpoint also shows in [`Self::checkpoints`] with its fields, but its signature only verifies as a v2 checkpoint.)
    fn any_checkpoints(&self) -> Vec<AnyCheckpoint>;
    /// Store a witness statement (JSON text).
    fn put_witness(&mut self, statement_json: &str) -> Result<(), LedgerError>;
    /// All witness statements, oldest first.
    fn witnesses(&self) -> Vec<String>;
}

#[derive(Debug, Default)]
struct Core {
    records: Vec<Vec<u8>>,
    leaves: Vec<Hash>,
    /// `levels[k - 1][i]` is the root of the aligned perfect subtree `leaves[i * 2^k .. (i + 1) * 2^k)`, built as leaves arrive (LEDGER-STORE-VERIFY).
    levels: Vec<Vec<Hash>>,
    checkpoints: Vec<AnyCheckpoint>,
    witnesses: Vec<String>,
}

/// Witness statements are JSON kept for display, and only this store reads them: a carriage return is not part of one.
fn witness_lines(text: &str) -> Result<Vec<String>, LoadError> {
    let lines = text_lines(text)?;
    Ok(lines
        .into_iter()
        .map(|l| l.strip_suffix('\r').map(str::to_string).unwrap_or(l))
        .collect())
}

impl Core {
    fn check_record(rec: &[u8]) -> Result<(), LedgerError> {
        if rec.is_empty() {
            return Err(LedgerError::Invalid("record is empty".into()));
        }
        if rec.len() > MAX_RECORD_BYTES {
            return Err(LedgerError::Limit("record is larger than 64 KiB".into()));
        }
        Ok(())
    }

    /// The Merkle root of the first `m` leaves (the RFC 6962 shape of `entropa_core::merkle::root`), folded from at most log2(m) aligned subtrees: O(log m).
    fn prefix_root(&self, m: usize) -> Option<Hash> {
        if m == 0 || m > self.leaves.len() {
            return None;
        }
        Some(self.range_root(0, m))
    }

    /// The root of `leaves[offset .. offset + len)`; `offset` is a multiple of the largest power of two below `len` (or `len` is a power of two), so every left part is an aligned subtree.
    fn range_root(&self, offset: usize, len: usize) -> Hash {
        if len == 1 {
            return self.leaves[offset];
        }
        if len.is_power_of_two() {
            let k = len.trailing_zeros() as usize;
            return self.levels[k - 1][offset >> k];
        }
        let left = len.next_power_of_two() / 2;
        node_hash(
            &self.range_root(offset, left),
            &self.range_root(offset + left, len - left),
        )
    }

    /// Keep the first `n` records only; no checkpoint may count more. The subtrees are cut back with them: no store for reading looks at
    /// one beyond its records, but the parts of a store agree.
    fn keep_first(&mut self, n: usize) {
        self.records.truncate(n);
        self.leaves.truncate(n);
        for (i, level) in self.levels.iter_mut().enumerate() {
            level.truncate(n >> (i + 1));
        }
    }

    /// How many records the last checkpoint counts.
    fn covered(&self) -> usize {
        match self.checkpoints.last() {
            Some(AnyCheckpoint::V1(c)) => c.size,
            Some(AnyCheckpoint::V2(c)) => c.size,
            Some(AnyCheckpoint::V3(c)) => c.size,
            None => 0,
        }
    }

    fn push(&mut self, rec: &[u8]) -> usize {
        self.leaves.push(leaf_hash(rec));
        // complete every aligned subtree that this leaf closes
        let n = self.leaves.len();
        let mut k = 1;
        while n.is_multiple_of(1usize << k) {
            let i = n / (1usize << k) - 1;
            let (l, r) = if k == 1 {
                (self.leaves[2 * i], self.leaves[2 * i + 1])
            } else {
                (self.levels[k - 2][2 * i], self.levels[k - 2][2 * i + 1])
            };
            if self.levels.len() < k {
                self.levels.push(Vec::new());
            }
            self.levels[k - 1].push(node_hash(&l, &r));
            k += 1;
        }
        self.records.push(rec.to_vec());
        self.records.len() - 1
    }

    /// The checkpoint fields every kind must satisfy: not beyond the records, the root of exactly that prefix, not older than the previous checkpoint.
    fn check_parts(&self, size: usize, root: Hash) -> Result<(), LedgerError> {
        if size > self.records.len() {
            return Err(LedgerError::Invalid(
                "checkpoint covers more records than exist".into(),
            ));
        }
        let expected = if size == 0 {
            Some(leaf_hash(&[]))
        } else {
            self.prefix_root(size)
        };
        if expected != Some(root) {
            return Err(LedgerError::Invalid(
                "checkpoint root does not match the records".into(),
            ));
        }
        if let Some(last) = self.checkpoints.last() {
            let (last_size, last_root) = match last {
                AnyCheckpoint::V1(c) => (c.size, c.root),
                AnyCheckpoint::V2(c) => (c.size, c.root),
                AnyCheckpoint::V3(c) => (c.size, c.root),
            };
            if size < last_size || (size == last_size && root != last_root) {
                return Err(LedgerError::Invalid(
                    "checkpoint is older than the previous one".into(),
                ));
            }
        }
        Ok(())
    }

    fn check_checkpoint(&self, cp: &Checkpoint) -> Result<(), LedgerError> {
        self.check_parts(cp.size, cp.root)?;
        if matches!(
            self.checkpoints.last(),
            Some(AnyCheckpoint::V2(_) | AnyCheckpoint::V3(_))
        ) {
            return Err(LedgerError::Invalid(
                "a v1 checkpoint cannot follow a v2 or v3 checkpoint".into(),
            ));
        }
        Ok(())
    }

    /// The counter and chain digest the next v2 or v3 checkpoint must carry: one past the last v2 or v3 checkpoint (1 and zero when there is none).
    fn next_in_chain(&self) -> (u64, Hash) {
        match self.checkpoints.last() {
            Some(AnyCheckpoint::V2(p)) => (p.counter + 1, p.chain_digest()),
            Some(AnyCheckpoint::V3(p)) => (p.counter + 1, p.chain_digest()),
            _ => (1, [0u8; 32]),
        }
    }

    /// A v3 checkpoint: it continues the v2 or v3 chain (counter plus one, the previous chain digest; 1 and zero when it is the first)
    /// and names the same log id and role as the v3 checkpoint before it. That it names the ledger in its header is checked on load.
    fn check_checkpoint_v3(&self, cp: &CheckpointV3) -> Result<(), LedgerError> {
        self.check_parts(cp.size, cp.root)?;
        if let Some(AnyCheckpoint::V3(p)) = self.checkpoints.last() {
            if p.log_id != cp.log_id || p.role != cp.role {
                return Err(LedgerError::Invalid(
                    "the v3 checkpoint names another ledger than the one before it".into(),
                ));
            }
        }
        let (want_counter, want_prev) = self.next_in_chain();
        if cp.counter != want_counter || cp.prev != want_prev {
            return Err(LedgerError::Invalid(
                "the v3 checkpoint does not continue the chain".into(),
            ));
        }
        Ok(())
    }

    /// A v2 checkpoint: the counter is the previous v2 counter plus one (1 for the first, which may follow v1 ones), `prev` is the chain digest of the previous v2 checkpoint (zero for the first).
    fn check_checkpoint_v2(&self, cp: &CheckpointV2) -> Result<(), LedgerError> {
        self.check_parts(cp.size, cp.root)?;
        if matches!(self.checkpoints.last(), Some(AnyCheckpoint::V3(_))) {
            return Err(LedgerError::Invalid(
                "a v2 checkpoint cannot follow a v3 checkpoint".into(),
            ));
        }
        let (want_counter, want_prev) = self.next_in_chain();
        if cp.counter != want_counter || cp.prev != want_prev {
            return Err(LedgerError::Invalid(
                "the v2 checkpoint does not continue the chain".into(),
            ));
        }
        Ok(())
    }

    /// The checkpoints in the v1 shape (a v2 checkpoint keeps its fields; its signature verifies only as a v2 checkpoint).
    fn view(&self) -> Vec<Checkpoint> {
        self.checkpoints
            .iter()
            .map(|c| match c {
                AnyCheckpoint::V1(c) => c.clone(),
                AnyCheckpoint::V2(c) => Checkpoint {
                    root: c.root,
                    size: c.size,
                    timestamp: c.timestamp,
                    proposer_pubkey: c.proposer_pubkey.clone(),
                    signature: c.signature.clone(),
                },
                AnyCheckpoint::V3(c) => Checkpoint {
                    root: c.root,
                    size: c.size,
                    timestamp: c.timestamp,
                    proposer_pubkey: c.proposer_pubkey.clone(),
                    signature: c.signature.clone(),
                },
            })
            .collect()
    }

    /// What a new statement must be. One that ends in a carriage return would lose it on the next load; a ledger that holds one
    /// still loads.
    fn check_new_witness(s: &str) -> Result<(), LedgerError> {
        if s.ends_with('\r') {
            return Err(LedgerError::Invalid(
                "witness statement must not end in a carriage return".into(),
            ));
        }
        Core::check_witness(s)
    }
    fn check_witness(s: &str) -> Result<(), LedgerError> {
        if s.len() > MAX_WITNESS_BYTES
            || s.contains('\n')
            || serde_json::from_str::<serde_json::Value>(s).is_err()
        {
            return Err(LedgerError::Invalid(
                "witness statement must be one line of JSON".into(),
            ));
        }
        Ok(())
    }
}

/// An in-memory store (tests and dry runs).
#[derive(Debug, Default)]
pub struct MemoryStore {
    core: Core,
}

impl LedgerStore for MemoryStore {
    fn append(&mut self, record: &[u8]) -> Result<usize, LedgerError> {
        Core::check_record(record)?;
        self.core.check_version_1(record, false)?;
        Ok(self.core.push(record))
    }
    fn len(&self) -> usize {
        self.core.records.len()
    }
    fn record(&self, index: usize) -> Option<Vec<u8>> {
        self.core.records.get(index).cloned()
    }
    fn put_checkpoint(&mut self, cp: &Checkpoint) -> Result<(), LedgerError> {
        self.core.check_checkpoint(cp)?;
        self.core.checkpoints.push(AnyCheckpoint::V1(cp.clone()));
        Ok(())
    }
    fn put_checkpoint_v2(&mut self, cp: &CheckpointV2) -> Result<(), LedgerError> {
        self.core.check_checkpoint_v2(cp)?;
        self.core.checkpoints.push(AnyCheckpoint::V2(cp.clone()));
        Ok(())
    }
    fn checkpoints(&self) -> Vec<Checkpoint> {
        self.core.view()
    }
    fn any_checkpoints(&self) -> Vec<AnyCheckpoint> {
        self.core.checkpoints.clone()
    }
    fn put_witness(&mut self, s: &str) -> Result<(), LedgerError> {
        Core::check_new_witness(s)?;
        self.core.witnesses.push(s.to_string());
        Ok(())
    }
    fn witnesses(&self) -> Vec<String> {
        self.core.witnesses.clone()
    }
}

/// A store kept in a local directory (`records.log`, `checkpoints.log`, `witnesses.log`, one hex or
/// JSON line per entry). Only one writer has it open: the writer holds an operating-system lock on the
/// file `.lock` for as long as the store is open, and the system releases it when the writer's process
/// ends, however it ends, so a crash leaves nothing a person must remove. The file itself is never
/// deleted (deleting it would let one process lock the old file while another locks a new one).
#[derive(Debug)]
pub struct FileStore {
    dir: PathBuf,
    /// The writer's lock on `.lock`, given up when the store is dropped; None for a reader.
    _lock: Option<HeldLock>,
    /// The lock on the file that stood there before the switch to version 2, for as long as the store that switched is open.
    _before: Option<HeldLock>,
    core: Core,
    read_only: bool,
    repairs: Vec<String>,
    /// How long each ledger file was when a read-only opening read it.
    read: [Option<u64>; 3],
    /// This opening moved a cut last record line aside: that was the one record a stopped writer leaves. A look moves nothing: it left
    /// the cut line out.
    cut_record: bool,
    /// Opened by [`FileStore::look`].
    looking: bool,
    /// See [`FileStore::sealed_part`].
    newer: bool,
    /// The ledger was closed to version 1 records: this store was opened as one that is, or closed it.
    switched: bool,
    owner: Owner,
    /// Set when a write failed: the file may end with part of a line, so every later write is refused until the store is opened
    /// again (the open repairs the cut line). Reads go on.
    poisoned: bool,
}

const POISONED: &str = "a write failed on this handle; open the store again";

/// Whether the checkpoint `cp` of the ledger folder `name` is signed with the key `pubkey_hex`; if not, why nothing is appended there.
/// It says which of the two it is as far as the line shows it; the path is never named.
fn signed_by(cp: &AnyCheckpoint, pubkey_hex: &str, name: &str) -> Result<(), LedgerError> {
    let (ok, names) = match cp {
        AnyCheckpoint::V1(c) => (c.verify_signature(pubkey_hex), &c.proposer_pubkey),
        AnyCheckpoint::V2(c) => (c.verify_signature(pubkey_hex), &c.proposer_pubkey),
        AnyCheckpoint::V3(c) => (c.verify_signature(pubkey_hex), &c.proposer_pubkey),
    };
    if ok {
        return Ok(());
    }
    let which = if names == pubkey_hex {
        "it names this key, but its signature does not fit: the file was changed"
    } else {
        "it names another key: the node has another key now than when the ledger was made, or the file was changed"
    };
    Err(LedgerError::Verify(format!(
        "the last checkpoint in {name}/checkpoints.log was not signed by this node's key, so nothing was written; {which} \
         (docs/RUNBOOK-FAILURES.md, \"A last checkpoint this node did not sign\")"
    )))
}

/// Why nothing is appended to the ledger folder `name` when more than one of its `records` has no checkpoint (the last one covers
/// `covered`): a stopped writer leaves one at most, so a person has to find out what happened. The path is never named.
pub fn too_many_uncovered(name: &str, records: usize, covered: usize) -> String {
    format!(
        "{name}/records.log holds {records} records and the last checkpoint covers {covered}; a stopped writer leaves one more at \
         most, so nothing was written: a person must look (docs/RUNBOOK-FAILURES.md, \"More than one record without a checkpoint\")"
    )
}

/// The bytes after the last newline of `bytes`, when the file does not end with one: (length kept, the cut tail).
fn cut_tail(bytes: &[u8]) -> Option<(usize, &[u8])> {
    if bytes.is_empty() || bytes.ends_with(b"\n") {
        return None;
    }
    let keep = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    Some((keep, &bytes[keep..]))
}

/// How many records a checkpoint covers.
fn covered_by(cp: &AnyCheckpoint) -> usize {
    match cp {
        AnyCheckpoint::V1(c) => c.size,
        AnyCheckpoint::V2(c) => c.size,
        AnyCheckpoint::V3(c) => c.size,
    }
}

/// What a writer of version 1 records says of a ledger that holds version 2 records, or is about to.
pub const HOLDS_VERSION_2: &str = "this ledger holds version 2 records, or was being changed to them, and this program writes version 1 records only, so nothing \
     was written (docs/RUNBOOK-FAILURES.md, \"A ledger with version 2 records\")";

/// What a writer of version 2 records says where the header is missing.
const NO_HEADER_2: &str = "this ledger holds version 2 records, and its header (ledger.id), which keeps older programs out, is gone or says something \
     else: nothing was written (docs/RUNBOOK-FAILURES.md, \"A ledger with version 2 records\")";
/// What it says where the switch was begun and the header is missing.
const BEGUN_NO_HEADER_2: &str = "this ledger holds version 1 records only; its change to version 2 records was begun, as its lock is a folder, but its \
     header (ledger.id) is gone or says something else: nothing was written (docs/RUNBOOK-FAILURES.md, \"A ledger with version 2 records\")";
/// What it says of a ledger nobody has switched.
const NOT_SWITCHED: &str = "this ledger holds version 1 records only";
/// Why a ledger whose header names its log is not switched.
const HAS_LOG_ID: &str = "this ledger has a header that names its log, as version 3 checkpoints need it, and the header of version 2 records names none; \
     such a ledger cannot be changed to version 2 records yet, and nothing was changed";

/// What an opening for writing says when another program holds the ledger's lock. Nothing was read, repaired or written then.
pub const HELD_ELSEWHERE: &str = "the store is open elsewhere (another writer holds its lock file)";

/// The lock's name in the ledger folder.
pub(crate) const LOCK: &str = ".lock";

/// Take the writer lock on `dir/.lock`: refused at once if another handle holds it.
fn take_writer_lock(dir: &Path) -> Result<HeldLock, LedgerError> {
    writer_lock(dir, || ())
}

/// `just_looked` is where a test lets another writer be quicker.
fn writer_lock(dir: &Path, just_looked: impl FnOnce()) -> Result<HeldLock, LedgerError> {
    // a ledger with version 2 records has a folder there, so that no older program can take the lock; its header says it first, and a
    // switch may have stopped between the two
    let closed = || {
        let by_folder = crate::switch::lock_is_folder(dir);
        // a header that is none ends the opening here, before a cut line is moved aside; it might have said version 2
        if by_folder || crate::header::closes_version_1(dir)? {
            return Err(LedgerError::Verify(HOLDS_VERSION_2.into()));
        }
        Ok(())
    };
    closed()?;
    just_looked();
    let lock = locked(&dir.join(LOCK))?;
    // a writer that held it may have closed the ledger just before
    closed()?;
    Ok(lock)
}

/// The lock of a writer of version 2 records on a ledger whose header says 2: in the folder, or on the file where the switch stopped
/// before it, or an older program made one since.
fn take_lock_2(dir: &Path, just_taken: impl FnOnce()) -> Result<HeldLock, LedgerError> {
    if fs::symlink_metadata(dir.join(LOCK)).is_ok_and(|m| m.is_file()) {
        let lock = locked(&dir.join(LOCK))?;
        just_taken();
        // a file that another writer put a folder in the place of, just before this lock was taken, keeps nobody out
        if !crate::switch::lock_is_folder(dir) {
            return Ok(lock);
        }
    }
    crate::switch::take_folder_lock(dir)
}

/// How often the lock in the new folder is asked for, and how long apart: 5 seconds in all.
const NEW_LOCK_TRIES: u32 = 500;
const NEW_LOCK_WAIT: std::time::Duration = std::time::Duration::from_millis(10);

/// Puts the lock folder in the place of the lock file, whose lock the caller holds, and takes the lock in it. Another program can be
/// quicker there. One that only looks (a server that finds the change not finished) gives the lock back, and is waited for. One that
/// wrote ended what the caller has read of the ledger: refused.
fn change_places(dir: &Path) -> Result<HeldLock, LedgerError> {
    // the length and the last line of both files; until the folder is there the caller's lock keeps everybody out
    let written = || -> Result<_, LedgerError> {
        let of = |f: &str| Ok(fingerprint(&dir.join(f))?.map(|p| (p.len, p.last)));
        Ok((of("records.log")?, of("checkpoints.log")?))
    };
    let before = written()?;
    crate::switch::lock_becomes_folder(dir, true, || ())?;
    #[cfg(all(test, unix))]
    quicker_writer_tests::folder_is_there();
    let mut tries = 1;
    let lock = loop {
        match crate::switch::take_folder_lock(dir) {
            Err(LedgerError::Io(m)) if m == HELD_ELSEWHERE && tries < NEW_LOCK_TRIES => {
                tries += 1;
                std::thread::sleep(NEW_LOCK_WAIT);
            }
            r => break r?,
        }
    };
    if written()? != before {
        return Err(LedgerError::Io(
            "another program wrote into this ledger while it was being changed; nothing was written, give the same command again"
                .into(),
        ));
    }
    Ok(lock)
}

/// Why the ledger in `dir` takes no record of either version: its last whole line is a version 2 record, and the header that says so is
/// gone. `None` for every other ledger, and where that cannot be read. Only the end of the records file is read.
pub fn header_is_lost(dir: &Path) -> Option<&'static str> {
    if crate::header::says_records_2(dir) != Ok(false) {
        return None;
    }
    let tail = read_tail(&dir.join("records.log"), 2 * TAIL_BYTES)?;
    let whole = &tail[..tail.iter().rposition(|b| *b == b'\n')?];
    let from = whole.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    let last = hex::decode(&whole[from..]).ok()?;
    crate::is_version_2(&last).then_some(NO_HEADER_2)
}

/// The last `most` bytes of a file, or all of it.
fn read_tail(path: &Path, most: u64) -> Option<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    f.seek(SeekFrom::Start(len.saturating_sub(most))).ok()?;
    let mut tail = Vec::new();
    f.take(most).read_to_end(&mut tail).ok()?;
    Some(tail)
}

/// Open the lock file `at`, or make it, and take its lock.
pub(crate) fn locked(at: &Path) -> Result<HeldLock, LedgerError> {
    crate::switch::no_link(at)?;
    // read and write access: Windows can lock only a handle opened for reading or writing; the file holds no data
    let f = open_lock(at, || {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(at)
    })
    .map_err(io)?;
    match f.try_lock() {
        Ok(()) => Ok(HeldLock::of(f)),
        Err(fs::TryLockError::WouldBlock) => Err(LedgerError::Io(HELD_ELSEWHERE.into())),
        Err(fs::TryLockError::Error(e)) if e.kind() == std::io::ErrorKind::Unsupported => {
            Err(LedgerError::Io(
                "this file system does not support file locks, so only one writer could not be made sure of; use a local disk".into(),
            ))
        }
        Err(fs::TryLockError::Error(e)) => Err(LedgerError::Io(format!(
            "cannot take the store's lock ({:?})",
            e.kind()
        ))),
    }
}

pub(crate) fn io(e: std::io::Error) -> LedgerError {
    LedgerError::Io(format!("{:?}", e.kind()))
}

fn corrupt(what: &str) -> LedgerError {
    LedgerError::Corrupt(what.to_string())
}

/// Why a ledger file that is not UTF-8 is refused, by both loaders.
const NOT_TEXT: &str = "a ledger file is not text";

/// The text of a ledger file (empty for a missing one); `read` gets the number of bytes read, also when the file is refused. With
/// `wait` (a read-only open) a last line without its newline is given time to be finished, see `finish_line`.
fn file_text(path: &Path, read: &mut Option<u64>, wait: bool) -> Result<String, LoadError> {
    let failed = |e| LoadError::Fixed(io(e));
    let mut bytes = Vec::new();
    // only a regular file: opening a named pipe that nobody writes to waits for ever
    match open_regular(path) {
        Ok(mut f) => {
            f.read_to_end(&mut bytes).map_err(failed)?;
            if wait && !bytes.is_empty() && !bytes.ends_with(b"\n") {
                finish_line(path, &mut f, &mut bytes).map_err(failed)?;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(failed(e)),
    }
    *read = Some(bytes.len() as u64);
    // the same refusal the byte loader gives
    String::from_utf8(bytes).map_err(|_| LoadError::Fixed(corrupt(NOT_TEXT)))
}

/// The first `n` bytes of a ledger file, none for one that is missing. A file that holds fewer was put in the place of the one that was
/// measured.
fn first_bytes(path: &Path, n: u64) -> Result<String, LoadError> {
    use std::io::Read;
    let failed = |e| LoadError::Fixed(io(e));
    let mut bytes = Vec::new();
    match open_regular(path) {
        Ok(f) => {
            f.take(n).read_to_end(&mut bytes).map_err(failed)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(failed(e)),
    }
    if bytes.len() as u64 != n {
        return Err(LoadError::Fixed(corrupt("a ledger file got shorter")));
    }
    String::from_utf8(bytes).map_err(|_| LoadError::Fixed(corrupt(NOT_TEXT)))
}

/// Whether the first `n` bytes of a file end with a whole line.
fn ends_a_line(path: &Path, n: u64) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let mut last = [0u8];
    n == 0
        || open_regular(path).is_ok_and(|mut f| {
            f.seek(SeekFrom::Start(n - 1)).is_ok()
                && f.read_exact(&mut last).is_ok()
                && last == *b"\n"
        })
}

/// `bytes` (read from `f`) end inside a line, which is what a read sees while a writer appends it. Read what is added and, once
/// that line has its newline, cut `bytes` right after it. The result is used only if the file read again from its start still
/// begins with it, so that a file cut and written anew in between never joins two lines. Otherwise `bytes` still end inside the
/// line (and are refused). Gives up after `LINE_IDLE_WAITS` waits with nothing added, or `LINE_WAITS` in all.
fn finish_line(path: &Path, f: &mut fs::File, bytes: &mut Vec<u8>) -> std::io::Result<()> {
    let cut = bytes.len();
    let mut idle = 0;
    for _ in 0..LINE_WAITS {
        std::thread::sleep(LINE_WAIT);
        let seen = bytes.len();
        f.read_to_end(bytes)?;
        if let Some(i) = bytes[seen..].iter().position(|b| *b == b'\n') {
            let end = seen + i + 1;
            if fs::read(path)?.get(..end) == Some(&bytes[..end]) {
                bytes.truncate(end);
            } else {
                bytes.truncate(cut);
            }
            return Ok(());
        }
        idle = if bytes.len() == seen { idle + 1 } else { 0 };
        if idle == LINE_IDLE_WAITS {
            break;
        }
    }
    Ok(())
}

/// The lines of a ledger file's text; a text that does not end with a newline is refused as `Partial`.
fn text_lines(text: &str) -> Result<Vec<String>, LoadError> {
    if !text.is_empty() && !text.ends_with('\n') {
        return Err(LoadError::Partial(corrupt("file ends with a partial line")));
    }
    // split at the newline only, as the bounded reader does: a carriage return is part of the line
    Ok(text.split_terminator('\n').map(str::to_string).collect())
}

const NOT_CLOSED: &str = "the ledger is not closed to version 1 records yet";
fn no_record_2(why: &str) -> LedgerError {
    LedgerError::Invalid(format!(
        "this is no version 2 record for this ledger, and nothing was written: {why}"
    ))
}

/// What a writer of version 2 records holds of its ledger besides the records.
#[derive(Debug, Default)]
struct Owner {
    /// The public key of the signer the ledger was opened for; None when it was opened for nobody.
    signer: Option<String>,
    /// The owner's rules as somebody counted them: they serve only while they have seen as many records as there are.
    rules: Option<OwnerRules>,
}

impl Owner {
    /// The rules with `record` taken as the next one of a ledger that holds `records`; or why it is not.
    fn takes(
        &self,
        record: &[u8],
        pubkey_hex: &str,
        records: usize,
    ) -> Result<OwnerRules, LedgerError> {
        // hex in capitals is the same key
        if !self
            .signer
            .as_ref()
            .is_some_and(|k| k.eq_ignore_ascii_case(pubkey_hex))
        {
            return Err(no_record_2(
                "the store was opened for another key, or for none",
            ));
        }
        let mut rules = self.counted(records)?.clone();
        let (payload, label) =
            decode_record(record).map_err(|_| no_record_2("it does not decode"))?;
        let event = crate::verify_any(&payload, pubkey_hex)?;
        let crate::AnyEvent::V2(ev) = &event else {
            return Err(no_record_2("it is of version 1"));
        };
        if label.as_deref() != Some(ev.kind()) {
            return Err(no_record_2("its label is not its kind"));
        }
        rules.next(&event).map_err(no_record_2)?;
        Ok(rules)
    }
    fn counted(&self, records: usize) -> Result<&OwnerRules, LedgerError> {
        self.rules
            .as_ref()
            .filter(|r| r.seen() == records)
            .ok_or_else(|| {
                no_record_2("the owner's rules were not counted over the records it holds")
            })
    }
}

/// Refuses a version 2 record on every way that asks no rules of an owner.
fn not_version_2(record: &[u8]) -> Result<(), LedgerError> {
    if crate::is_version_2(record) {
        return Err(LedgerError::Invalid(
            "a version 2 record goes into a ledger only through the call that asks its ledger's rules; nothing was written".into(),
        ));
    }
    Ok(())
}

impl Core {
    /// Refuses a ledger that takes no version 1 record any more: it was `switched`, or its last record is of version 2.
    fn check_old(&self, switched: bool) -> Result<(), LedgerError> {
        if switched || self.records.last().is_some_and(|r| crate::is_version_2(r)) {
            return Err(LedgerError::Verify(HOLDS_VERSION_2.into()));
        }
        Ok(())
    }
    /// What every append of version 1 asks: the record is not of version 2, and none of version 2 stands before it.
    fn check_version_1(&self, record: &[u8], switched: bool) -> Result<(), LedgerError> {
        not_version_2(record)?;
        self.check_old(switched)
    }
    /// Load the record lines (lower-case hex, each a valid record).
    fn load_records(&mut self, recs: Vec<String>) -> Result<(), LoadError> {
        let fixed = |m: &str| LoadError::Fixed(corrupt(m));
        for line in recs {
            if line.bytes().any(|b| b.is_ascii_uppercase()) {
                return Err(fixed("a record line is not lower-case hex"));
            }
            let bytes = hex::decode(&line).map_err(|_| fixed("a record line is not hex"))?;
            Core::check_record(&bytes)
                .map_err(|_| fixed("a stored record is empty or too large"))?;
            self.push(&bytes);
        }
        Ok(())
    }

    /// Load the checkpoint lines; each must match the records loaded.
    fn load_checkpoints(&mut self, cps: Vec<String>) -> Result<(), LoadError> {
        for line in cps {
            // the same limit as the bounded reader's, so no two readers disagree about a ledger
            if line.len() > crate::raw::MAX_CHECKPOINT_LINE {
                return Err(LoadError::Fixed(corrupt("a line is too long")));
            }
            let cp = crate::raw::parse_checkpoint_text(&line).map_err(LoadError::Fixed)?;
            let size = match &cp {
                AnyCheckpoint::V1(c) => c.size,
                AnyCheckpoint::V2(c) => c.size,
                AnyCheckpoint::V3(c) => c.size,
            };
            let r = match &cp {
                AnyCheckpoint::V3(c) => self.check_checkpoint_v3(c),
                AnyCheckpoint::V2(c) => self.check_checkpoint_v2(c),
                AnyCheckpoint::V1(c) => self.check_checkpoint(c),
            };
            if r.is_err() {
                let e = corrupt("a checkpoint does not match the records");
                // counting records beyond those read: what a read sees when records were appended after it read them
                return Err(if size > self.records.len() {
                    LoadError::Ahead(e)
                } else {
                    LoadError::Fixed(e)
                });
            }
            self.checkpoints.push(cp);
        }
        Ok(())
    }

    /// Load the witness lines.
    fn load_witnesses(&mut self, wits: Vec<String>) -> Result<(), LoadError> {
        for line in wits {
            Core::check_witness(&line)
                .map_err(|_| LoadError::Fixed(corrupt("a witness line is not valid")))?;
            self.witnesses.push(line);
        }
        Ok(())
    }
}

impl MemoryStore {
    /// A store holding the given bytes of `records.log`, `checkpoints.log` and `witnesses.log` (empty for a missing file), checked
    /// line by line as a file store's load checks them: a cut last line, a bad line, or a checkpoint that does not match the records is
    /// refused. `header` is the text of `ledger.id` (`None` when the ledger has none): it is checked as a file store checks it, so a v3
    /// checkpoint needs a header that names its log id and role. Nothing is read from or written to a file.
    pub fn from_ledger_bytes(
        records: &[u8],
        checkpoints: &[u8],
        witnesses: &[u8],
        header: Option<&[u8]>,
    ) -> Result<MemoryStore, LedgerError> {
        let text = |b: &[u8]| {
            std::str::from_utf8(b)
                .map(str::to_string)
                .map_err(|_| corrupt(NOT_TEXT))
        };
        let mut core = Core::default();
        let load = |core: &mut Core| -> Result<(), LoadError> {
            core.load_records(text_lines(&text(records).map_err(LoadError::Fixed)?)?)?;
            core.load_checkpoints(text_lines(&text(checkpoints).map_err(LoadError::Fixed)?)?)?;
            core.load_witnesses(witness_lines(&text(witnesses).map_err(LoadError::Fixed)?)?)?;
            // the header is checked as a file store checks it: strict text, and every v3 checkpoint must name it
            let id = match header {
                None => None,
                Some(h) if h.len() as u64 > crate::header::MAX_HEADER_BYTES => {
                    return Err(LoadError::Fixed(corrupt(crate::header::HEADER_NOT_VALID)));
                }
                Some(h) => crate::header::parse_any_header(&text(h).map_err(LoadError::Fixed)?)
                    .map_err(LoadError::Fixed)?,
            };
            crate::header::check_header(id.as_ref(), &core.checkpoints).map_err(LoadError::Fixed)
        };
        load(&mut core).map_err(LoadError::into_inner)?;
        Ok(MemoryStore { core })
    }
}

/// A ledger as a stop may have left it, read without changing it: a cut last checkpoint line is passed over.
pub struct Found {
    /// The whole lines, checked as an opening checks them.
    pub ledger: MemoryStore,
    /// Whether the last checkpoint line is cut.
    pub cut_checkpoint: bool,
}
impl Found {
    /// Reads the ledger at `dir`. An error for a cut last record line, and for whatever no opening takes.
    pub fn at(dir: &Path) -> Result<Found, LedgerError> {
        FileStore::is_there(dir)?;
        let read = |f: &str| match fs::read(dir.join(f)) {
            Ok(b) => Ok(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(io(e)),
        };
        let [records, mut checkpoints, witnesses] = [
            read(LEDGER_FILES[0])?,
            read(LEDGER_FILES[1])?,
            read(LEDGER_FILES[2])?,
        ];
        let header = crate::header::read_text(dir)?;
        let whole = cut_tail(&checkpoints).map(|(keep, _)| keep);
        checkpoints.truncate(whole.unwrap_or(checkpoints.len()));
        Ok(Found {
            ledger: MemoryStore::from_ledger_bytes(
                &records,
                &checkpoints,
                &witnesses,
                header.as_deref().map(str::as_bytes),
            )?,
            cut_checkpoint: whole.is_some(),
        })
    }
}

/// Why a load failed: `Partial` (a cut last line) and `Ahead` (a checkpoint counting more records than were read) are what a reader
/// sees when it reads while a writer appends; anything else (a bad line, a root or chain that does not match, an I/O error) is `Fixed`.
enum LoadError {
    Partial(LedgerError),
    Ahead(LedgerError),
    Fixed(LedgerError),
}
impl LoadError {
    fn into_inner(self) -> LedgerError {
        match self {
            LoadError::Partial(e) | LoadError::Ahead(e) | LoadError::Fixed(e) => e,
        }
    }
}

/// The ledger files a load reads, in the order it reads them.
const LEDGER_FILES: [&str; 3] = ["records.log", "checkpoints.log", "witnesses.log"];
/// A read-only open that meets a cut line or a checkpoint ahead of its records reads again at most this many times in all...
const READ_ATTEMPTS: u32 = 3;
/// ...this long apart, and only when a file has changed since it was read (a writer is appending): a ledger whose files stay as
/// they were read is refused at once, with the same error.
const REREAD_WAIT: std::time::Duration = std::time::Duration::from_millis(5);
/// How long a read-only open waits for a half-written last line: this long between looks,
const LINE_WAIT: std::time::Duration = std::time::Duration::from_millis(1);
/// giving up after this many looks with nothing added,
const LINE_IDLE_WAITS: u32 = 500;
/// or this many looks in all.
const LINE_WAITS: u32 = 2_000;

/// What the looks for one answer have read of `records.log` and `checkpoints.log`, for a reader that must not pass over what it saw: each
/// file has to begin with it whenever it is read again ([`FileStore::look_after`]). A cut last line of `records.log` counts as far as it
/// went. One of `checkpoints.log` does not count: a repair moves it aside, and its record is held here by itself.
#[derive(Debug, Default)]
pub struct ReadBefore {
    files: [Option<(usize, blake3::Hash)>; 2],
    gone: bool,
}
impl ReadBefore {
    /// Whether a file no longer began with what was read before. The opening that found it was refused.
    pub fn gone(&self) -> bool {
        self.gone
    }
    /// Takes the bytes that were read of file `f`, as [`LEDGER_FILES`] counts.
    fn take(&mut self, f: usize, bytes: &[u8]) -> Result<(), LedgerError> {
        let bytes = match f {
            0 => bytes,
            _ => &bytes[..bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1)],
        };
        if let Some((n, hash)) = self.files[f] {
            if bytes.get(..n).map(blake3::hash) != Some(hash) {
                self.gone = true;
                return Err(corrupt(
                    "a ledger file no longer begins with what was read of it",
                ));
            }
        }
        self.files[f] = Some((bytes.len(), blake3::hash(bytes)));
        Ok(())
    }
}

/// Whether every ledger file a load read still has the length it had when read (0 when missing); files it did not reach are not looked at.
fn unchanged_since(dir: &Path, read: &[Option<u64>; 3]) -> bool {
    LEDGER_FILES
        .iter()
        .zip(read)
        .all(|(f, r)| r.is_none_or(|n| fs::metadata(dir.join(f)).map_or(0, |m| m.len()) == n))
}

impl FileStore {
    /// Open or create the store in `dir`. Fails if another writer holds the lock, or if the records no longer match
    /// the stored checkpoints. A last line cut off without its newline is first saved aside and dropped (see `repairs`),
    /// unless a stored checkpoint counts it, which fails. To append, use [`FileStore::open_to_append`]: this opening drops the cut line
    /// also when whole records without a checkpoint stand before it. The appends of the node core then refuse this store (see
    /// [`FileStore::cut_record_moved`]), but one opened again no longer knows of the cut line.
    pub fn open(dir: &Path) -> Result<FileStore, LedgerError> {
        FileStore::open_writer(dir, false, None)
    }

    /// [`FileStore::open`] for a caller that is about to append. A stopped writer leaves one record without a checkpoint at most,
    /// whole or cut short. When a last line is cut and there are more, the cut record among them, this fails with
    /// `LedgerError::Verify` ([`too_many_uncovered`]) before anything is moved. With no line cut a ledger with more still opens:
    /// the append itself refuses it.
    pub fn open_to_append(dir: &Path) -> Result<FileStore, LedgerError> {
        FileStore::open_writer(dir, true, None)
    }

    /// [`FileStore::open_to_append`] for a caller that signs with the key `pubkey_hex`: also refused when the last checkpoint is not
    /// signed with it (see [`FileStore::last_checkpoint_is_of`]), before anything is moved.
    pub fn open_to_append_as(dir: &Path, pubkey_hex: &str) -> Result<FileStore, LedgerError> {
        FileStore::open_writer(dir, true, Some(pubkey_hex))
    }

    /// [`FileStore::open_to_append_as`] for a ledger in which a person looks at a cut record line, and at everything `look` does not
    /// take. `look` sees the ledger under the writer lock before a byte of it is changed, as it will be when a cut last checkpoint line
    /// is moved aside; its error ends the opening, and every file stays as it is.
    pub fn open_to_append_after(
        dir: &Path,
        pubkey_hex: &str,
        look: impl FnOnce(&Found) -> Result<(), LedgerError>,
    ) -> Result<FileStore, LedgerError> {
        crate::durable::create_dir_durably(dir).map_err(io)?;
        let lock = take_writer_lock(dir)?;
        look(&Found::at(dir)?)?;
        FileStore::open_locked(dir, lock, true, Some(pubkey_hex))
    }

    /// Makes the records that are there durable, and the name of their file. A writer that signs a checkpoint over a record another
    /// one wrote asks for this first: that one may have stopped before it did, and a checkpoint must never outlive its record.
    pub fn sync_records(&self) -> Result<(), LedgerError> {
        let f = OpenOptions::new()
            .append(true)
            .open(self.dir.join(LEDGER_FILES[0]))
            .map_err(io)?;
        crate::durable::sync_data(&f).map_err(io)?;
        crate::durable::sync_dir(&self.dir)
            .map_err(|_| LedgerError::Io(crate::durable::DIR_SYNC_FAILED.into()))
    }

    /// Whether the ledger holds version 2 records, or its header says that it is about to. Only the last record under a checkpoint is
    /// looked at: no version 1 record may stand after a version 2 one.
    pub fn holds_version_2(&self) -> Result<bool, LedgerError> {
        let covered = self.core.checkpoints.last().map_or(0, covered_by);
        let last = covered.checked_sub(1).and_then(|i| self.record(i));
        Ok(last.is_some_and(|r| crate::is_version_2(&r))
            || crate::header::says_records_2(&self.dir)?)
    }

    /// Fails with `LedgerError::Verify` when there is a last checkpoint and it is not signed with the key `pubkey_hex`. A writer asks
    /// before it signs the next one: that one covers every record that is there, in the order they are in.
    pub fn last_checkpoint_is_of(&self, pubkey_hex: &str) -> Result<(), LedgerError> {
        match self.core.checkpoints.last() {
            Some(cp) => signed_by(cp, pubkey_hex, &self.name()),
            None => Ok(()),
        }
    }

    /// Open for writing, by the holder of `pubkey_hex`, a ledger whose header says that it holds version 2 records, or is about to.
    pub fn open_to_append_2(dir: &Path, pubkey_hex: &str) -> Result<FileStore, LedgerError> {
        if !crate::header::says_records_2(dir)? {
            let holds =
                FileStore::open_if_there(dir)?.map_or(Ok(false), |s| s.holds_version_2())?;
            let why = match (holds, crate::switch::lock_is_folder(dir)) {
                (true, _) => NO_HEADER_2,
                (false, true) => BEGUN_NO_HEADER_2,
                (false, false) => NOT_SWITCHED,
            };
            return Err(LedgerError::Verify(why.into()));
        }
        let mut store =
            FileStore::open_locked(dir, take_lock_2(dir, || ())?, true, Some(pubkey_hex))?;
        store.switched = true;
        Ok(store)
    }

    /// [`FileStore::open_to_append_2`], or a ledger of version 1 records that can be switched. Nothing is switched by opening it.
    pub fn open_to_switch(dir: &Path, pubkey_hex: &str) -> Result<FileStore, LedgerError> {
        FileStore::to_switch(dir, pubkey_hex, || ())
    }

    /// `just_opened` is where a test lets another writer be quicker.
    fn to_switch(
        dir: &Path,
        pubkey_hex: &str,
        just_opened: impl FnOnce(),
    ) -> Result<FileStore, LedgerError> {
        if crate::header::says_records_2(dir)? || crate::switch::lock_is_folder(dir) {
            return FileStore::open_to_append_2(dir, pubkey_hex);
        }
        if crate::header::read_header(dir)?.is_some() {
            return Err(LedgerError::Verify(HAS_LOG_ID.into()));
        }
        // a ledger that lost its header and its lock: refused before a lock file is made
        if FileStore::open_if_there(dir)
            .is_ok_and(|s| s.is_some_and(|s| s.holds_version_2() == Ok(true)))
        {
            return Err(LedgerError::Verify(NO_HEADER_2.into()));
        }
        let opened = FileStore::open_to_append_as(dir, pubkey_hex);
        just_opened();
        if crate::header::says_records_2(dir)? || crate::switch::lock_is_folder(dir) {
            // another writer switched it meanwhile: a lock on the file it replaced keeps nobody out
            drop(opened);
            return FileStore::open_to_append_2(dir, pubkey_hex);
        }
        let store = opened?;
        if store.holds_version_2()? {
            return Err(LedgerError::Verify(NO_HEADER_2.into()));
        }
        Ok(store)
    }

    /// Close this ledger to every writer of version 1 records, for ever: first by its header, then by a folder in the place of the
    /// lock file. Whatever of it an earlier try did is not done again; a closed ledger stays as it is. The old lock is held until this
    /// store is dropped.
    pub fn switch_to_version_2(&mut self) -> Result<(), LedgerError> {
        if self.read_only {
            return Err(LedgerError::Io("the store is open read-only".into()));
        }
        crate::switch::way_is_free(&self.dir)?;
        if !crate::header::says_records_2(&self.dir)? {
            if crate::header::read_header(&self.dir)?.is_some() {
                return Err(LedgerError::Verify(HAS_LOG_ID.into()));
            }
            let text = crate::header::RECORDS_2_HEADER.as_bytes();
            crate::durable::create_new_durably(&self.dir, crate::header::HEADER_FILE, text, 0o644)
                .map_err(io)?;
        }
        #[cfg(feature = "faults")]
        crate::faults::abort_at("switch-header");
        if !crate::switch::lock_is_folder(&self.dir) {
            let new = change_places(&self.dir)?;
            self._before = self._lock.replace(new);
        }
        crate::switch::sweep(&self.dir)?;
        #[cfg(feature = "faults")]
        crate::faults::abort_at("switch-lock");
        self.switched = true;
        Ok(())
    }

    /// The owner's rules ([`crate::OwnerRules`]) over the records a checkpoint covers, for a ledger that holds the version 1 kinds
    /// `accept` takes; or which record breaks one. No signature is checked here.
    pub fn owner_rules(&self, accept: fn(Kind) -> bool) -> Result<OwnerRules, LedgerError> {
        let mut rules = OwnerRules::new(crate::LedgerKind::of(accept));
        for i in 0..self.core.checkpoints.last().map_or(0, covered_by) {
            let broken = |why: &str| LedgerError::Verify(format!("record {i}: {why}"));
            let ev = self
                .record(i)
                .and_then(|r| decode_record(&r).ok())
                .and_then(|(payload, _)| crate::decode_any(&payload).ok())
                .ok_or_else(|| broken("the event does not decode"))?;
            rules.next(&ev).map_err(broken)?;
            if !ev.fits(accept) {
                return Err(broken("not an accepted kind for this ledger"));
            }
        }
        Ok(rules)
    }

    /// Counts [`FileStore::owner_rules`] and keeps the count for [`FileStore::append_version_2`].
    pub fn count_owner_rules(
        &mut self,
        accept: fn(Kind) -> bool,
    ) -> Result<OwnerRules, LedgerError> {
        let rules = self.owner_rules(accept)?;
        self.owner.rules = Some(rules.clone());
        Ok(rules)
    }

    /// Append a version 2 record: the only way there is. The ledger must be closed to version 1 records
    /// ([`FileStore::switch_to_version_2`]) and its rules counted over every record it holds ([`FileStore::count_owner_rules`]; after
    /// that this keeps the count). The record must be signed with the key `pubkey_hex`, for which the store
    /// was opened, stand under its own label and keep the rules.
    /// A refused record changes nothing.
    pub fn append_version_2(
        &mut self,
        record: &[u8],
        pubkey_hex: &str,
    ) -> Result<usize, LedgerError> {
        Core::check_record(record)?;
        if !self.switched {
            return Err(no_record_2(NOT_CLOSED));
        }
        let rules = self
            .owner
            .takes(record, pubkey_hex, self.core.records.len())?;
        self.write_line("records.log", &hex::encode(record))?;
        self.cut_record = false;
        self.owner.rules = Some(rules);
        Ok(self.core.push(record))
    }

    fn open_writer(
        dir: &Path,
        to_append: bool,
        signer: Option<&str>,
    ) -> Result<FileStore, LedgerError> {
        crate::durable::create_dir_durably(dir).map_err(io)?;
        FileStore::open_locked(dir, take_writer_lock(dir)?, to_append, signer)
    }

    fn open_locked(
        dir: &Path,
        lock: HeldLock,
        to_append: bool,
        signer: Option<&str>,
    ) -> Result<FileStore, LedgerError> {
        #[cfg(any(test, feature = "sync-seam"))]
        crate::durable::seam::note_writer_open();
        let mut store = FileStore {
            dir: dir.to_path_buf(),
            _lock: Some(lock),
            _before: None,
            core: Core::default(),
            read_only: false,
            looking: false,
            newer: false,
            repairs: Vec::new(),
            cut_record: false,
            switched: false,
            owner: Owner {
                signer: signer.map(str::to_string),
                rules: None,
            },
            read: [None; 3],
            poisoned: false,
        };
        store.repair_cut_tails(to_append, signer)?;
        store.load()?;
        if let Some(key) = signer {
            store.last_checkpoint_is_of(key)?;
        }
        Ok(store)
    }

    /// Whether another program holds the writer lock of the version 1 ledger in `dir` at this moment. The lock is taken and given back at
    /// once; no file is made, read or changed. Everything that cannot be told so is `false`, for the opening to judge.
    pub fn held_elsewhere(dir: &Path) -> bool {
        let at = dir.join(LOCK);
        if !fs::symlink_metadata(&at).is_ok_and(|m| m.is_file()) {
            return false;
        }
        let lock = OpenOptions::new().read(true).write(true).open(at);
        lock.is_ok_and(|f| matches!(f.try_lock(), Err(fs::TryLockError::WouldBlock)))
    }

    /// Whether there is a ledger at `dir` to open: `false` only when nothing at all has that name (a ledger not started yet). Anything
    /// else there that is not a readable folder, or a folder in which one of the ledger's files is a link that leads nowhere or not
    /// a regular file, is an error: it would read as an empty ledger, or be waited for.
    pub fn is_there(dir: &Path) -> Result<bool, LedgerError> {
        let gone = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
        match fs::symlink_metadata(dir) {
            Err(e) if gone(&e) => return Ok(false),
            Err(_) => return Err(LedgerError::Io("the store directory cannot be read".into())),
            Ok(_) if !dir.is_dir() => {
                return Err(LedgerError::Io(
                    "the store directory is not a directory, or a link that leads nowhere".into(),
                ))
            }
            Ok(_) => {}
        }
        for f in LEDGER_FILES.iter().chain([&crate::header::HEADER_FILE]) {
            let p = dir.join(f);
            match fs::metadata(&p) {
                Ok(m) if m.is_file() => {}
                Ok(_) => return Err(LedgerError::Io(format!("{f} is not a regular file"))),
                Err(e) if gone(&e) && fs::symlink_metadata(&p).is_err_and(|e| gone(&e)) => {}
                Err(_) => {
                    return Err(LedgerError::Io(format!(
                        "{f} cannot be read, or is a link that leads nowhere"
                    )))
                }
            }
        }
        Ok(true)
    }

    /// [`FileStore::open_read_only`] for a ledger that may not have been started: `None` only when nothing at all is at `dir`
    /// (see [`FileStore::is_there`]).
    pub fn open_if_there(dir: &Path) -> Result<Option<FileStore>, LedgerError> {
        if !FileStore::is_there(dir)? {
            return Ok(None);
        }
        FileStore::open_read_only(dir).map(Some)
    }

    /// Open an EXISTING store for reading only: no directory is created, no lock file is written or removed, and every write is refused. It works on read-only
    /// media and while a writer holds the store (a reader sees the files as they were when it loaded). A half-written last line is given a short time to be finished; one that stays is refused like in `open`.
    pub fn open_read_only(dir: &Path) -> Result<FileStore, LedgerError> {
        FileStore::open_reading(dir, false, None)
    }

    /// One look at a ledger that another program may be writing: [`FileStore::open_if_there`], except that a last line of
    /// `records.log` without its newline is left out instead of waited for, and `true` says so. Nothing is decided here: a cut line or
    /// a record that no checkpoint counts is for the caller to judge.
    pub fn look(dir: &Path) -> Result<Option<(FileStore, bool)>, LedgerError> {
        if !FileStore::is_there(dir)? {
            return Ok(None);
        }
        let store = FileStore::open_reading(dir, true, None)?;
        let cut = store.cut_record;
        Ok(Some((store, cut)))
    }

    /// [`FileStore::look`], refused when a file no longer begins with what was read `before`; what this look reads is added to it, also
    /// when the look is refused. A ledger that is gone is read as one whose files are empty.
    pub fn look_after(
        dir: &Path,
        before: &mut ReadBefore,
    ) -> Result<Option<(FileStore, bool)>, LedgerError> {
        let store = FileStore::open_after(dir, true, before)?;
        Ok(store.map(|s| {
            let cut = s.cut_record;
            (s, cut)
        }))
    }

    /// [`FileStore::open_if_there`], refused like [`FileStore::look_after`].
    pub fn open_if_there_after(
        dir: &Path,
        before: &mut ReadBefore,
    ) -> Result<Option<FileStore>, LedgerError> {
        FileStore::open_after(dir, false, before)
    }

    fn open_after(
        dir: &Path,
        looking: bool,
        before: &mut ReadBefore,
    ) -> Result<Option<FileStore>, LedgerError> {
        if !FileStore::is_there(dir)? {
            before.take(0, b"")?;
            before.take(1, b"")?;
            return Ok(None);
        }
        FileStore::open_reading(dir, looking, Some(before)).map(Some)
    }

    /// How long `records.log` and `checkpoints.log` were at one and the same moment, while another program may be writing: the
    /// checkpoints had the same length before and after the records were measured, and files that only grow had it in between too. A
    /// moment within a checkpoint line is none. Asked `tries` times, a millisecond apart; None when there was no such moment.
    pub fn moment(dir: &Path, tries: u32) -> Result<Option<[u64; 2]>, LedgerError> {
        // a file that is not there has no bytes; one whose length cannot be asked may have some
        let length = |f: usize| match fs::metadata(dir.join(LEDGER_FILES[f])) {
            Ok(m) => Ok(m.len()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(io(e)),
        };
        for n in 0..tries {
            if n > 0 {
                std::thread::sleep(LINE_WAIT);
            }
            let checkpoints = length(1)?;
            #[cfg(test)]
            look_tests::measuring();
            let records = length(0)?;
            if length(1)? == checkpoints && ends_a_line(&dir.join(LEDGER_FILES[1]), checkpoints) {
                return Ok(Some([records, checkpoints]));
            }
        }
        Ok(None)
    }

    /// The part of a ledger opened for reading only that its last checkpoint counts. [`FileStore::newer_records`] is true from then on.
    /// Never for an approvals ledger: a denial or a revocation that is being written must not be left out of an answer.
    pub fn sealed_part(mut self) -> FileStore {
        if self.read_only {
            self.core.keep_first(self.core.covered());
            self.newer = true;
        }
        self
    }

    /// Whether this is the sealed part of a ledger that another program was writing (see [`FileStore::sealed_part`]).
    pub fn newer_records(&self) -> bool {
        self.newer
    }

    /// The root of the first `n` records; None for no record and for more than there are.
    pub fn root_of_first(&self, n: usize) -> Option<Hash> {
        self.core.prefix_root(n)
    }

    fn open_reading(
        dir: &Path,
        looking: bool,
        mut before: Option<&mut ReadBefore>,
    ) -> Result<FileStore, LedgerError> {
        if !dir.is_dir() {
            return Err(LedgerError::Io("the store directory does not exist".into()));
        }
        let mut attempt = 1;
        loop {
            let mut store = FileStore {
                dir: dir.to_path_buf(),
                _before: None,
                _lock: None, // a read-only store never creates, locks or removes the lock file (test ro3 pins that)
                core: Core::default(),
                read_only: true,
                looking,
                newer: false,
                repairs: Vec::new(),
                cut_record: false,
                switched: false,
                owner: Owner::default(),
                read: [None; 3],
                poisoned: false,
            };
            let mut read = [None; 3];
            let e = match store.load_into(&mut read, before.as_deref_mut()) {
                Ok(()) => {
                    store.read = read;
                    return Ok(store);
                }
                // a cut line or a checkpoint ahead of the records: what a read during an append sees; read again only while a file
                // is still changing, at most READ_ATTEMPTS reads in all. Never for anything else, and never a repair or a write.
                Err(LoadError::Partial(e) | LoadError::Ahead(e)) if attempt < READ_ATTEMPTS => e,
                Err(e) => return Err(e.into_inner()),
            };
            std::thread::sleep(REREAD_WAIT);
            if unchanged_since(dir, &read) {
                return Err(e);
            }
            attempt += 1;
        }
    }

    /// What the writer open repaired, one line each (empty when nothing was cut off).
    pub fn repairs(&self) -> &[String] {
        &self.repairs
    }

    /// For a store opened for reading only: whether a ledger file has another length than when it was read, as beside a writer.
    pub fn files_changed(&self) -> bool {
        !unchanged_since(&self.dir, &self.read)
    }

    /// Whether this opening moved a cut last line of `records.log` aside. With whole records without a checkpoint before it, more was
    /// left than one stopped writer leaves.
    pub fn cut_record_moved(&self) -> bool {
        self.cut_record
    }

    /// WRITER open only: a last line that a crash or a full disk cut off (no newline at the end) of `records.log` or
    /// `checkpoints.log` is saved to `<file>.partial-<n>` (synced) and then dropped. A cut record line that a stored checkpoint
    /// counts (an acknowledged record was damaged) is refused, and nothing is changed. `to_append`: see [`FileStore::open_to_append`],
    /// and `signer`: see [`FileStore::open_to_append_as`].
    fn repair_cut_tails(
        &mut self,
        to_append: bool,
        signer: Option<&str>,
    ) -> Result<(), LedgerError> {
        let read = |f: &str| match fs::read(self.dir.join(f)) {
            Ok(b) => Ok(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(io(e)),
        };
        let (records, checkpoints) = (read("records.log")?, read("checkpoints.log")?);
        let (rec_cut, cp_cut) = (cut_tail(&records), cut_tail(&checkpoints));
        if rec_cut.is_none() && cp_cut.is_none() {
            return Ok(());
        }
        if rec_cut.is_some() || to_append {
            let whole = records.iter().filter(|b| **b == b'\n').count();
            let mut covered = 0;
            let mut last = None;
            let cp_keep = cp_cut.map_or(checkpoints.len(), |(k, _)| k);
            let text = std::str::from_utf8(&checkpoints[..cp_keep])
                .map_err(|_| corrupt("a checkpoint line is not text"))?;
            for line in text.lines() {
                let cp = crate::raw::parse_checkpoint_text(line)?;
                covered = match &cp {
                    AnyCheckpoint::V1(c) => c.size,
                    AnyCheckpoint::V2(c) => c.size,
                    AnyCheckpoint::V3(c) => c.size,
                };
                last = Some(cp);
                if rec_cut.is_some() && covered > whole {
                    return Err(corrupt("a cut record line is counted by a checkpoint"));
                }
            }
            if let (Some(cp), Some(key)) = (&last, signer) {
                signed_by(cp, key, &self.name())?;
            }
            let there = whole + usize::from(rec_cut.is_some());
            if to_append && there > covered.saturating_add(1) {
                return Err(LedgerError::Verify(too_many_uncovered(
                    &self.name(),
                    there,
                    covered,
                )));
            }
        }
        for (file, cut) in [("records.log", rec_cut), ("checkpoints.log", cp_cut)] {
            let Some((keep, tail)) = cut else { continue };
            let mut n = 1;
            let (side, mut f) = loop {
                let side = format!("{file}.partial-{n}");
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(self.dir.join(&side))
                {
                    Ok(f) => break (side, f),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => n += 1,
                    Err(e) => return Err(io(e)),
                }
            };
            // the cut bytes are kept before anything is dropped
            f.write_all(tail).map_err(io)?;
            f.sync_all().map_err(io)?;
            // and the side file's name is made durable before the cut bytes are dropped
            crate::durable::sync_dir(&self.dir)
                .map_err(|_| LedgerError::Io(crate::durable::DIR_SYNC_FAILED.into()))?;
            let w = OpenOptions::new()
                .write(true)
                .open(self.dir.join(file))
                .map_err(io)?;
            w.set_len(keep as u64).map_err(io)?;
            w.sync_all().map_err(io)?;
            self.cut_record |= file == "records.log";
            self.repairs.push(format!(
                "dropped a partial last line of {file} ({} bytes, cut off by a crash or a full disk), saved to {side}",
                tail.len()
            ));
        }
        Ok(())
    }

    /// The name of the ledger's own folder (never the path to it), for a message.
    pub fn name(&self) -> String {
        self.dir
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned())
    }

    /// WRITER only: set aside the whole record lines after the first `keep`, which a crash between a record line and its
    /// checkpoint leaves behind (written, never acknowledged). Their bytes are saved first to `records.log.uncovered-<n>`
    /// (synced), then they are dropped. A record the last checkpoint covers is never set aside (refused), a checkpoint is never
    /// touched, and a read-only store refuses. Returns one line saying what was set aside, or None when nothing was.
    pub fn set_aside_records_after(&mut self, keep: usize) -> Result<Option<String>, LedgerError> {
        if self.read_only {
            return Err(LedgerError::Io("the store is open read-only".into()));
        }
        if self.poisoned {
            return Err(LedgerError::Io(POISONED.into()));
        }
        let covered = match self.core.checkpoints.last() {
            Some(AnyCheckpoint::V1(c)) => c.size,
            Some(AnyCheckpoint::V2(c)) => c.size,
            Some(AnyCheckpoint::V3(c)) => c.size,
            None => 0,
        };
        if keep < covered {
            return Err(LedgerError::Invalid(
                "a record a checkpoint covers is never set aside".into(),
            ));
        }
        let n = self.core.records.len();
        if keep >= n {
            return Ok(None);
        }
        let side = set_lines_aside(&self.dir, keep, n - keep, false)?;
        self.core = Core::default();
        self.load()?;
        Ok(Some(format!(
            "set aside {} record(s) written but never covered by a checkpoint (never acknowledged), saved to {side}",
            n - keep
        )))
    }

    fn load(&mut self) -> Result<(), LedgerError> {
        self.load_into(&mut [None; 3], None)
            .map_err(LoadError::into_inner)
    }

    /// Load the three files in order; `read` gets the byte length read from each (`None` for a file not reached).
    fn load_into(
        &mut self,
        read: &mut [Option<u64>; 3],
        before: Option<&mut ReadBefore>,
    ) -> Result<(), LoadError> {
        if self.looking {
            return self.load_look(read, before);
        }
        // the files are read in the reverse of the order they are written in (records, then the checkpoint over them, then what
        // witnesses say about it), so a line read here never refers to one that a later read of an earlier file misses. They are
        // still checked records first, so which error is reported does not change.
        let wits = file_text(
            &self.dir.join(LEDGER_FILES[2]),
            &mut read[2],
            self.read_only,
        );
        let cps = file_text(
            &self.dir.join(LEDGER_FILES[1]),
            &mut read[1],
            self.read_only,
        );
        let recs = file_text(
            &self.dir.join(LEDGER_FILES[0]),
            &mut read[0],
            self.read_only,
        );
        if let Some(before) = before {
            for (f, text) in [(0, &recs), (1, &cps)] {
                if let Ok(text) = text {
                    before.take(f, text.as_bytes()).map_err(LoadError::Fixed)?;
                }
            }
        }
        self.load_checked(&recs?, &cps?, wits)
    }

    /// The files of a ledger that another program may be writing, both as they were at one [`FileStore::moment`], when that program had
    /// one record at most without a checkpoint. What comes later is the same as what comes just after the look. A last record line that
    /// was cut at that moment is left out, and `cut_record` says so.
    fn load_look(
        &mut self,
        read: &mut [Option<u64>; 3],
        mut before: Option<&mut ReadBefore>,
    ) -> Result<(), LoadError> {
        // read before the moment, so that no statement is about a longer ledger
        let wits = file_text(&self.dir.join(LEDGER_FILES[2]), &mut read[2], true);
        let moment = FileStore::moment(&self.dir, LINE_IDLE_WAITS).map_err(LoadError::Fixed)?;
        let Some([records, checkpoints]) = moment else {
            return Err(LoadError::Fixed(corrupt(
                "the last checkpoint line is not whole",
            )));
        };
        (read[0], read[1]) = (Some(records), Some(checkpoints));
        #[cfg(test)]
        look_tests::begun();
        let cps = first_bytes(&self.dir.join(LEDGER_FILES[1]), checkpoints)?;
        if let Some(before) = before.as_deref_mut() {
            before.take(1, cps.as_bytes()).map_err(LoadError::Fixed)?;
        }
        #[cfg(test)]
        look_tests::between();
        let mut recs = first_bytes(&self.dir.join(LEDGER_FILES[0]), records)?;
        if let Some(before) = before {
            before.take(0, recs.as_bytes()).map_err(LoadError::Fixed)?;
        }
        let whole = recs.rfind('\n').map_or(0, |i| i + 1);
        self.cut_record = whole < recs.len();
        recs.truncate(whole);
        self.load_checked(&recs, &cps, wits)
    }

    fn load_checked(
        &mut self,
        recs: &str,
        cps: &str,
        wits: Result<String, LoadError>,
    ) -> Result<(), LoadError> {
        self.core.load_records(text_lines(recs)?)?;
        self.core.load_checkpoints(text_lines(cps)?)?;
        // the header is only a label: each v3 line signs its own log id and role, and must name the ledger the header names
        let header = crate::header::read_header(&self.dir).map_err(LoadError::Fixed)?;
        crate::header::check_header(header.as_ref(), &self.core.checkpoints)
            .map_err(LoadError::Fixed)?;
        self.core.load_witnesses(witness_lines(&wits?)?)
    }

    fn write_line(&mut self, file: &str, line: &str) -> Result<(), LedgerError> {
        if self.read_only {
            return Err(LedgerError::Io("the store is open read-only".into()));
        }
        if self.poisoned {
            return Err(LedgerError::Io(POISONED.into()));
        }
        let r = write_line_at(&self.dir, file, line);
        self.poisoned = r.is_err();
        r
    }
}

/// Append one line to `dir/file` and sync it (the one write path of both writers, so the test fault points cover both).
fn write_line_at(dir: &Path, file: &str, line: &str) -> Result<(), LedgerError> {
    // a file's first line makes the file's name new: its directory is synced too before the line is acknowledged
    let (mut f, was_empty) = crate::durable::open_append(&dir.join(file)).map_err(io)?;
    #[cfg(feature = "faults")]
    {
        let point = if file == "records.log" {
            "torn-record"
        } else {
            "torn-checkpoint"
        };
        if crate::faults::hit(point) {
            let _ = f.write_all(&line.as_bytes()[..line.len() / 2]);
            let _ = f.sync_data();
            std::process::abort();
        }
        let short = if file == "records.log" {
            "short-record"
        } else {
            "short-checkpoint"
        };
        if crate::faults::hit(short) {
            let _ = f.write_all(&line.as_bytes()[..line.len() / 2]);
            let _ = f.sync_data();
            return Err(LedgerError::Io("StorageFull".into()));
        }
    }
    f.write_all(format!("{line}\n").as_bytes()).map_err(io)?;
    crate::durable::finish_append(&dir.join(file), &f, was_empty).map_err(|e| match e {
        crate::durable::AppendError::Io(e) => io(e),
        crate::durable::AppendError::DirSync => {
            LedgerError::Io(crate::durable::DIR_SYNC_FAILED.into())
        }
    })
}

impl LedgerStore for FileStore {
    fn append(&mut self, record: &[u8]) -> Result<usize, LedgerError> {
        Core::check_record(record)?;
        self.core.check_version_1(record, self.switched)?;
        self.write_line("records.log", &hex::encode(record))?;
        // what an earlier writer left is settled; a record without a checkpoint is this writer's own from here on
        self.cut_record = false;
        Ok(self.core.push(record))
    }
    fn len(&self) -> usize {
        self.core.records.len()
    }
    fn record(&self, index: usize) -> Option<Vec<u8>> {
        self.core.records.get(index).cloned()
    }
    fn put_checkpoint(&mut self, cp: &Checkpoint) -> Result<(), LedgerError> {
        self.core.check_checkpoint(cp)?;
        let line =
            serde_json::to_string(cp).map_err(|_| LedgerError::Invalid("checkpoint".into()))?;
        // never write a line the reader would refuse (it would leave the store unopenable)
        crate::raw::check_checkpoint_line(&line)?;
        self.write_line("checkpoints.log", &line)?;
        self.core.checkpoints.push(AnyCheckpoint::V1(cp.clone()));
        Ok(())
    }
    fn put_checkpoint_v2(&mut self, cp: &CheckpointV2) -> Result<(), LedgerError> {
        self.core.check_checkpoint_v2(cp)?;
        let line =
            serde_json::to_string(cp).map_err(|_| LedgerError::Invalid("checkpoint".into()))?;
        // never write a line the reader would refuse (it would leave the store unopenable)
        crate::raw::check_checkpoint_line(&line)?;
        self.write_line("checkpoints.log", &line)?;
        self.core.checkpoints.push(AnyCheckpoint::V2(cp.clone()));
        Ok(())
    }
    fn checkpoints(&self) -> Vec<Checkpoint> {
        self.core.view()
    }
    fn any_checkpoints(&self) -> Vec<AnyCheckpoint> {
        self.core.checkpoints.clone()
    }
    fn put_witness(&mut self, s: &str) -> Result<(), LedgerError> {
        Core::check_new_witness(s)?;
        self.write_line("witnesses.log", s)?;
        self.core.witnesses.push(s.to_string());
        Ok(())
    }
    fn witnesses(&self) -> Vec<String> {
        self.core.witnesses.clone()
    }
}

/// Moves the `lines` whole record lines after the first `keep` out of `dir/records.log`: their bytes are saved first to
/// `records.log.uncovered-<n>` (synced), then they are dropped. Refused when the file does not hold exactly these lines, and, before anything
/// is saved, when it cannot be written. With `once`, when the last of those files before the first free number (counted up from 1) holds these
/// bytes already, left by a stop or a failure before the cut, it is synced again and no second copy is made (on Unix; elsewhere a second copy
/// is made); a file behind a gap in the numbers is not looked at. Without `once` every call makes a file of its own, which is evidence of each
/// stop. The caller holds the writer locks and has made sure that no checkpoint covers the lines. Returns the name of the file they are in.
/// For the writers of this workspace.
#[doc(hidden)]
pub fn set_lines_aside(
    dir: &Path,
    keep: usize,
    lines: usize,
    once: bool,
) -> Result<String, LedgerError> {
    let path = dir.join("records.log");
    let bytes = fs::read(&path).map_err(io)?;
    let mut off = 0;
    if keep > 0 {
        let mut seen = 0;
        for (i, b) in bytes.iter().enumerate() {
            if *b == b'\n' {
                seen += 1;
                if seen == keep {
                    off = i + 1;
                    break;
                }
            }
        }
        if seen < keep {
            return Err(corrupt("the record file is shorter than the store"));
        }
    }
    let tail = &bytes[off..];
    if !tail.ends_with(b"\n") || tail.iter().filter(|b| **b == b'\n').count() != lines {
        return Err(corrupt("the record file does not match the store"));
    }
    let w = OpenOptions::new().write(true).open(&path).map_err(io)?;
    let mut k = 1;
    let (side, made) = loop {
        let side = format!("records.log.uncovered-{k}");
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(&side))
        {
            Ok(f) => break (side, Some(f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                k += 1;
                let next = dir.join(format!("records.log.uncovered-{k}"));
                if once
                    && fs::symlink_metadata(next).is_err()
                    && holds_alone(&dir.join(&side), tail)
                {
                    break (side, None);
                }
            }
            Err(e) => return Err(io(e)),
        }
    };
    // the bytes are kept before anything is dropped
    let f = match made {
        Some(mut f) => {
            f.write_all(tail).map_err(io)?;
            f
        }
        None => fs::File::open(dir.join(&side)).map_err(io)?,
    };
    f.sync_all().map_err(io)?;
    crate::durable::sync_dir(dir)
        .map_err(|_| LedgerError::Io(crate::durable::DIR_SYNC_FAILED.into()))?;
    w.set_len(off as u64)
        .and_then(|()| w.sync_all())
        .map_err(|e| {
            LedgerError::Io(format!(
                "the lines are saved to {side}, but records.log could not be cut: {e}"
            ))
        })?;
    Ok(side)
}

/// `path` is a file of its own, reached by no link and no other name (it could be the record file itself), and holds exactly `bytes`.
#[cfg(unix)]
fn holds_alone(path: &Path, bytes: &[u8]) -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(path)
        .is_ok_and(|m| m.is_file() && m.nlink() == 1 && m.len() == bytes.len() as u64)
        && fs::read(path).is_ok_and(|b| b == bytes)
}
#[cfg(not(unix))]
fn holds_alone(_path: &Path, _bytes: &[u8]) -> bool {
    false
}

/// What a writer knows about one of its files after writing it: enough to see, cheaply, that nobody changed it since. An older line edited in
/// place to the same length, with the modification time put back, is not seen. For the writers of this workspace.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    len: u64,
    /// (device, inode) on Unix; (0, 0) elsewhere, where the length, time and last line remain.
    id: (u64, u64),
    mtime_ns: u128,
    /// blake3 of the last line (from the byte after the newline before it to the end of the file).
    last: [u8; 32],
}

/// The longest tail read to find a file's last line: a record line is at most 2 * 64 KiB of hex plus its newline.
const TAIL_BYTES: u64 = 2 * MAX_RECORD_BYTES as u64 + 2;

/// The [`Fingerprint`] of a ledger file as it is now; `None` when there is none. For the writers of this workspace.
#[doc(hidden)]
pub fn fingerprint(path: &Path) -> Result<Option<Fingerprint>, LedgerError> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io(e)),
    };
    let m = f.metadata().map_err(io)?;
    #[cfg(unix)]
    let id = {
        use std::os::unix::fs::MetadataExt;
        (m.dev(), m.ino())
    };
    #[cfg(not(unix))]
    let id = (0, 0);
    let mtime_ns = m
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    let len = m.len();
    let start = len.saturating_sub(TAIL_BYTES);
    f.seek(SeekFrom::Start(start)).map_err(io)?;
    let mut tail = Vec::with_capacity((len - start) as usize);
    f.read_to_end(&mut tail).map_err(io)?;
    let body = tail.strip_suffix(b"\n").unwrap_or(&tail);
    let from = body.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    Ok(Some(Fingerprint {
        len,
        id,
        mtime_ns,
        last: *blake3::hash(&tail[from..]).as_bytes(),
    }))
}

/// A writer that keeps only what the next append needs (the Merkle frontier, the record count and the last checkpoint) instead
/// of the whole ledger, made from a full [`FileStore::open`] by [`FileStore::into_warm`]. Between appends it gives up the lock;
/// [`WarmWriter::resume`] takes it again and says whether the record and checkpoint files are exactly as this writer left them
/// (length, file identity, modification time and the last line), and the header the same way. Anything else means: open the store in full again.
/// An older line edited in place to the same length, with its modification time put back, is not seen here; only a full open
/// sees it, so callers re-open in full every so often.
#[derive(Debug)]
pub struct WarmWriter {
    dir: PathBuf,
    lock: Option<HeldLock>,
    /// The lock on the file that the folder took the place of, as in [`FileStore`]; held as long as `lock`.
    before: Option<HeldLock>,
    size: usize,
    /// The roots of the aligned perfect subtrees that make up the tree of `size` leaves, largest first.
    frontier: Vec<Hash>,
    last: Option<AnyCheckpoint>,
    records: Option<Fingerprint>,
    checkpoints: Option<Fingerprint>,
    /// The header `ledger.id`, which every full open reads: a change to it also means a full open.
    header: Option<Fingerprint>,
    /// What a writer of version 2 records holds; None for one of version 1 records.
    owner: Option<Owner>,
    /// Set when a write failed (see [`FileStore`]): every later write is refused; make the writer again from a full open.
    poisoned: bool,
}

impl FileStore {
    /// Hand a writer's store over to a [`WarmWriter`], which keeps the lock until [`WarmWriter::release`]. Refused for a
    /// read-only store, when the last checkpoint does not cover every record, and for a ledger that takes no version 1 record.
    pub fn into_warm(self) -> Result<WarmWriter, LedgerError> {
        self.core.check_old(self.switched)?;
        self.warm(None)
    }

    /// [`FileStore::into_warm`] for a ledger closed to version 1 records, whose rules were counted over every record it holds
    /// ([`FileStore::count_owner_rules`]): the writer keeps the count and takes version 2 records only.
    pub fn into_warm_2(mut self) -> Result<WarmWriter, LedgerError> {
        if !self.switched {
            return Err(no_record_2(NOT_CLOSED));
        }
        self.owner.counted(self.core.records.len())?;
        let owner = std::mem::take(&mut self.owner);
        self.warm(Some(owner))
    }

    fn warm(mut self, owner: Option<Owner>) -> Result<WarmWriter, LedgerError> {
        if self.read_only {
            return Err(LedgerError::Io("the store is open read-only".into()));
        }
        if self.poisoned {
            return Err(LedgerError::Io(POISONED.into()));
        }
        let size = self.core.records.len();
        let last = self.core.checkpoints.last().cloned();
        let covered = match &last {
            Some(AnyCheckpoint::V1(c)) => c.size,
            Some(AnyCheckpoint::V2(c)) => c.size,
            Some(AnyCheckpoint::V3(c)) => c.size,
            None => 0,
        };
        if covered != size {
            return Err(LedgerError::Invalid(
                "the last checkpoint does not cover every record".into(),
            ));
        }
        let mut frontier = Vec::new();
        let mut offset = 0;
        for k in (0..usize::BITS).rev() {
            let part = 1usize << k;
            if size & part != 0 {
                frontier.push(self.core.range_root(offset, part));
                offset += part;
            }
        }
        Ok(WarmWriter {
            records: fingerprint(&self.dir.join("records.log"))?,
            checkpoints: fingerprint(&self.dir.join("checkpoints.log"))?,
            header: fingerprint(&self.dir.join(crate::header::HEADER_FILE))?,
            dir: std::mem::take(&mut self.dir),
            lock: self._lock.take(),
            before: self._before.take(),
            size,
            frontier,
            last,
            owner,
            poisoned: false,
        })
    }
}

impl WarmWriter {
    /// Give up the writer lock until the next [`Self::resume`].
    pub fn release(&mut self) {
        self.lock = None;
        self.before = None;
    }

    /// Puts the folder that keeps older programs out back in the place of a lock file: a copy of the ledger may have lost it.
    fn close_to_version_1(&mut self) -> Result<(), LedgerError> {
        if crate::switch::lock_is_folder(&self.dir) {
            return Ok(());
        }
        crate::switch::way_is_free(&self.dir)?;
        let new = change_places(&self.dir)?;
        self.before = self.lock.replace(new);
        Ok(())
    }

    /// Take the writer lock again (refused like [`FileStore::open`] while another writer holds it) and say whether the record
    /// and checkpoint files and the header are exactly as this writer left them. When they are not, the lock is given up again.
    pub fn resume(&mut self) -> Result<bool, LedgerError> {
        if self.lock.is_none() {
            // a header that is none now is a change: the full open, which the caller makes next, refuses it by name
            if crate::header::closes_version_1(&self.dir).is_err() {
                return Ok(false);
            }
            self.lock = Some(match self.owner {
                None => take_writer_lock(&self.dir)?,
                Some(_) => take_lock_2(&self.dir, || ())?,
            });
        }
        let same = fingerprint(&self.dir.join("records.log"))? == self.records
            && fingerprint(&self.dir.join("checkpoints.log"))? == self.checkpoints
            && fingerprint(&self.dir.join(crate::header::HEADER_FILE))? == self.header;
        if !same {
            self.lock = None;
        }
        Ok(same)
    }

    /// Number of records.
    pub fn len(&self) -> usize {
        self.size
    }

    /// True when there are no records.
    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// The last checkpoint (it covers every record).
    pub fn last_checkpoint(&self) -> Option<&AnyCheckpoint> {
        self.last.as_ref()
    }

    fn root_of(frontier: &[Hash]) -> Option<Hash> {
        let mut it = frontier.iter().rev();
        let mut r = *it.next()?;
        for h in it {
            r = node_hash(h, &r);
        }
        Some(r)
    }

    /// The Merkle root of the records (RFC 6962 shape, as `entropa_core::merkle::root`); None when there are none.
    pub fn root(&self) -> Option<Hash> {
        Self::root_of(&self.frontier)
    }

    /// The Merkle root the tree would have with `record` appended.
    pub fn root_with(&self, record: &[u8]) -> Hash {
        let mut f = self.frontier.clone();
        Self::push_leaf(&mut f, self.size, leaf_hash(record));
        Self::root_of(&f).unwrap_or_else(|| leaf_hash(record))
    }

    fn push_leaf(frontier: &mut Vec<Hash>, size: usize, leaf: Hash) {
        let mut h = leaf;
        let mut n = size;
        while n & 1 == 1 {
            let Some(left) = frontier.pop() else { break };
            h = node_hash(&left, &h);
            n >>= 1;
        }
        frontier.push(h);
    }

    fn locked(&self) -> Result<(), LedgerError> {
        if self.poisoned {
            return Err(LedgerError::Io(POISONED.into()));
        }
        if self.lock.is_none() {
            return Err(LedgerError::Io(
                "the warm writer does not hold the lock (resume first)".into(),
            ));
        }
        Ok(())
    }

    /// The owner's rules with every record taken; None for a writer of version 1 records.
    pub fn owner_rules(&self) -> Option<&OwnerRules> {
        self.owner.as_ref()?.rules.as_ref()
    }

    /// Append a version 1 record; returns its index. A writer of version 2 records refuses it.
    pub fn append(&mut self, record: &[u8]) -> Result<usize, LedgerError> {
        self.locked()?;
        Core::check_record(record)?;
        not_version_2(record)?;
        if self.owner.is_some() {
            return Err(LedgerError::Verify(HOLDS_VERSION_2.into()));
        }
        self.write_record(record)
    }

    /// [`FileStore::append_version_2`], which asks the same.
    pub fn append_version_2(
        &mut self,
        record: &[u8],
        pubkey_hex: &str,
    ) -> Result<usize, LedgerError> {
        self.locked()?;
        Core::check_record(record)?;
        let Some(owner) = &self.owner else {
            return Err(no_record_2(NOT_CLOSED));
        };
        let rules = owner.takes(record, pubkey_hex, self.size)?;
        self.close_to_version_1()?;
        let index = self.write_record(record)?;
        if let Some(owner) = &mut self.owner {
            owner.rules = Some(rules);
        }
        Ok(index)
    }

    fn write_record(&mut self, record: &[u8]) -> Result<usize, LedgerError> {
        if let Err(e) = write_line_at(&self.dir, "records.log", &hex::encode(record)) {
            self.poisoned = true;
            return Err(e);
        }
        Self::push_leaf(&mut self.frontier, self.size, leaf_hash(record));
        self.size += 1;
        self.records = fingerprint(&self.dir.join("records.log"))?;
        Ok(self.size - 1)
    }

    /// The rules of [`LedgerStore::put_checkpoint`] for a checkpoint of every record (the only kind a warm writer can check).
    fn check_parts(&self, size: usize, root: Hash) -> Result<(), LedgerError> {
        if size != self.size {
            return Err(LedgerError::Invalid(
                "a warm writer takes only a checkpoint of every record".into(),
            ));
        }
        let expected = self.root().unwrap_or_else(|| leaf_hash(&[]));
        if root != expected {
            return Err(LedgerError::Invalid(
                "checkpoint root does not match the records".into(),
            ));
        }
        if let Some(last) = &self.last {
            let (last_size, last_root) = match last {
                AnyCheckpoint::V1(c) => (c.size, c.root),
                AnyCheckpoint::V2(c) => (c.size, c.root),
                AnyCheckpoint::V3(c) => (c.size, c.root),
            };
            if size < last_size || (size == last_size && root != last_root) {
                return Err(LedgerError::Invalid(
                    "checkpoint is older than the previous one".into(),
                ));
            }
        }
        Ok(())
    }

    fn write_checkpoint(&mut self, line: &str, cp: AnyCheckpoint) -> Result<(), LedgerError> {
        crate::raw::check_checkpoint_line(line)?;
        if let Err(e) = write_line_at(&self.dir, "checkpoints.log", line) {
            self.poisoned = true;
            return Err(e);
        }
        self.last = Some(cp);
        self.checkpoints = fingerprint(&self.dir.join("checkpoints.log"))?;
        Ok(())
    }

    /// Store a v1 checkpoint of every record ([`LedgerStore::put_checkpoint`]'s rules).
    pub fn put_checkpoint(&mut self, cp: &Checkpoint) -> Result<(), LedgerError> {
        self.locked()?;
        self.check_parts(cp.size, cp.root)?;
        match self.last {
            Some(AnyCheckpoint::V3(_)) => {
                return Err(LedgerError::Invalid(
                    "a v1 checkpoint cannot follow a v2 or v3 checkpoint".into(),
                ))
            }
            Some(AnyCheckpoint::V2(_)) => {
                return Err(LedgerError::Invalid(
                    "a v1 checkpoint cannot follow a v2 checkpoint".into(),
                ))
            }
            Some(AnyCheckpoint::V1(_)) | None => {}
        }
        let line =
            serde_json::to_string(cp).map_err(|_| LedgerError::Invalid("checkpoint".into()))?;
        self.write_checkpoint(&line, AnyCheckpoint::V1(cp.clone()))
    }

    /// Store a v2 checkpoint of every record ([`LedgerStore::put_checkpoint_v2`]'s rules).
    pub fn put_checkpoint_v2(&mut self, cp: &CheckpointV2) -> Result<(), LedgerError> {
        self.locked()?;
        self.check_parts(cp.size, cp.root)?;
        let (want_counter, want_prev) = match &self.last {
            Some(AnyCheckpoint::V3(_)) => {
                return Err(LedgerError::Invalid(
                    "a v2 checkpoint cannot follow a v3 checkpoint".into(),
                ))
            }
            Some(AnyCheckpoint::V2(p)) => (p.counter + 1, p.chain_digest()),
            Some(AnyCheckpoint::V1(_)) | None => (1, [0u8; 32]),
        };
        if cp.counter != want_counter || cp.prev != want_prev {
            return Err(LedgerError::Invalid(
                "the v2 checkpoint does not continue the chain".into(),
            ));
        }
        let line =
            serde_json::to_string(cp).map_err(|_| LedgerError::Invalid("checkpoint".into()))?;
        self.write_checkpoint(&line, AnyCheckpoint::V2(cp.clone()))
    }
}

#[cfg(test)]
mod dir_sync_tests {
    use super::*;
    use crate::durable::seam::{count, fail_next};
    use entropa_core::transparency_log::TransparencyLog;
    use entropa_core::Probe;
    use std::sync::atomic::{AtomicU32, Ordering};

    static SEQ: AtomicU32 = AtomicU32::new(0);
    fn dir(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        // under the build's target directory: the ledger sources never read the environment (static check n1)
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/ledger-unit-tmp")
            .join(format!("dir-sync-{tag}-{}-{n}", std::process::id()))
    }
    fn key() -> Probe {
        Probe::from_signing_key_hex(&hex::encode([4u8; 32])).unwrap()
    }

    #[test]
    fn ds1_creating_each_ledger_file_syncs_the_directory_once() {
        let d = dir("ds1");
        let mut s = FileStore::open(&d).unwrap();
        let mut log = TransparencyLog::new();
        let c0 = count();
        s.append(b"record-0").unwrap();
        assert_eq!(
            count() - c0,
            1,
            "first record: the new records.log name is not made durable"
        );
        log.append(b"record-0");
        s.put_checkpoint(&log.checkpoint(&key(), 100)).unwrap();
        assert_eq!(
            count() - c0,
            2,
            "first checkpoint: the new checkpoints.log name is not made durable"
        );
    }

    #[test]
    fn ds2_a_new_store_directory_syncs_its_parent() {
        let d = dir("ds2");
        let c0 = count();
        let _s = FileStore::open(&d).unwrap();
        assert!(
            count() - c0 >= 1,
            "the new store directory's name is not made durable"
        );
    }

    #[test]
    fn ds3_a_side_file_is_made_durable_before_the_cut_bytes_are_dropped() {
        let d = dir("ds3");
        let mut s = FileStore::open(&d).unwrap();
        s.append(b"record-0").unwrap();
        drop(s);
        let mut f = OpenOptions::new()
            .append(true)
            .open(d.join("records.log"))
            .unwrap();
        f.write_all(b"7265").unwrap();
        drop(f);
        let c0 = count();
        let s = FileStore::open(&d).unwrap();
        assert_eq!(s.repairs.len(), 1);
        assert_eq!(count() - c0, 1, "the side file's name is not made durable");
        // an uncovered record set aside: its side file too
        let mut s = s;
        s.append(b"record-1").unwrap();
        let c1 = count();
        s.set_aside_records_after(0).unwrap();
        assert_eq!(
            count() - c1,
            1,
            "the set-aside file's name is not made durable"
        );
    }

    #[test]
    fn ds4_later_appends_do_not_sync_the_directory() {
        let d = dir("ds4");
        let mut s = FileStore::open(&d).unwrap();
        let mut log = TransparencyLog::new();
        s.append(b"record-0").unwrap();
        log.append(b"record-0");
        s.put_checkpoint(&log.checkpoint(&key(), 100)).unwrap();
        let c0 = count();
        for i in 1..100u64 {
            let r = format!("record-{i}");
            s.append(r.as_bytes()).unwrap();
            log.append(r.as_bytes());
            s.put_checkpoint(&log.checkpoint(&key(), 100 + i)).unwrap();
        }
        assert_eq!(
            count() - c0,
            0,
            "a directory sync on an append to an existing file"
        );
        drop(s);
        let c1 = count();
        let _s = FileStore::open(&d).unwrap();
        let _r = FileStore::open_read_only(&d).unwrap();
        assert_eq!(
            count() - c1,
            0,
            "a directory sync when opening an existing sound store"
        );
    }

    #[test]
    fn ds5_a_failed_directory_sync_refuses_the_append() {
        let d = dir("ds5");
        let mut s = FileStore::open(&d).unwrap();
        fail_next();
        let e = s.append(b"record-0").expect_err(
            "the first record was acknowledged though its file name may not be durable",
        );
        assert_eq!(
            format!("{e:?}"),
            "Io(\"cannot make the store directory durable (a new file's name may be lost on power loss)\")"
        );
    }

    #[test]
    fn ds6_the_first_line_is_taken_back_and_the_next_writer_begins_with_it_again() {
        let d = crate::switch::tests::Folder::new("dir-sync-ds6");
        let mut s = FileStore::open(&d).unwrap();
        fail_next();
        s.append(b"record-0").unwrap_err();
        assert_eq!(std::fs::read(d.join("records.log")).unwrap(), b"");
        drop(s);
        let mut s = FileStore::open(&d).unwrap();
        assert_eq!(s.append(b"record-0"), Ok(0));
        assert_eq!(s.len(), 1);
    }
}

#[cfg(test)]
mod look_tests {
    use super::*;
    use entropa_core::transparency_log::TransparencyLog;
    use entropa_core::Probe;
    use std::cell::RefCell;

    type Step = Box<dyn FnOnce()>;
    thread_local! {
        static STEP: RefCell<Option<Step>> = const { RefCell::new(None) };
        static BEGUN: RefCell<Option<Step>> = const { RefCell::new(None) };
        static MEASURING: RefCell<Vec<Step>> = const { RefCell::new(Vec::new()) };
    }
    /// What another program does each time one of this thread's looks has measured the checkpoints and not yet the records.
    pub(super) fn measuring() {
        let step = MEASURING.with(|s| s.borrow_mut().pop());
        if let Some(step) = step {
            step();
        }
    }
    /// What another program does when a look of this thread has begun and before it reads a file of the writer's.
    pub(super) fn begun() {
        let step = BEGUN.with(|s| s.borrow_mut().take());
        if let Some(step) = step {
            step();
        }
    }
    /// What another program does after a look of this thread has read the checkpoints and before it reads the records.
    pub(super) fn between() {
        let step = STEP.with(|s| s.borrow_mut().take());
        if let Some(step) = step {
            step();
        }
    }

    /// A ledger with `n` records, a checkpoint after each: its folder, and the lines of both files.
    fn ledger(tag: &str, n: usize) -> (PathBuf, Vec<String>, Vec<String>) {
        let key = Probe::from_signing_key_hex(&hex::encode([4u8; 32])).unwrap();
        // under the build's target directory: the ledger sources never read the environment (static check n1)
        let d = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/ledger-unit-tmp")
            .join(format!("look-{tag}-{}", &Probe::spawn().pubkey_hex()[..16]));
        let mut s = FileStore::open(&d).unwrap();
        let mut log = TransparencyLog::new();
        for i in 0..n {
            let r = format!("record-{i}");
            s.append(r.as_bytes()).unwrap();
            log.append(r.as_bytes());
            s.put_checkpoint(&log.checkpoint(&key, 100 + i as u64))
                .unwrap();
        }
        let lines = |f: &str| {
            let text = fs::read_to_string(d.join(f)).unwrap();
            text.split_inclusive('\n').map(str::to_string).collect()
        };
        let (r, c) = (lines("records.log"), lines("checkpoints.log"));
        (d, r, c)
    }
    /// Every reading adds what it read, also one that is refused, and the next one has to find it.
    #[test]
    fn rb1_what_was_read_before_is_the_beginning_of_the_file_or_the_opening_is_refused() {
        let half = |line: &str| line[..line.len() / 2].to_string();
        for looking in [true, false] {
            let (d, r, c) = ledger("before", 5);
            let hold = |records: String, checkpoints: String| {
                fs::write(d.join("records.log"), records).unwrap();
                fs::write(d.join("checkpoints.log"), checkpoints).unwrap();
            };
            let opened = |before: &mut ReadBefore| {
                let r = FileStore::open_after(&d, looking, before);
                (r.is_ok(), before.gone())
            };
            // records and half a record, then what an honest writer goes on with, or something else
            let first = r[..3].concat() + &half(&r[3]);
            for (records, checkpoints, stays) in [
                (first.clone(), c[..3].concat(), true),
                (r[..4].concat(), c[..4].concat(), true),
                (r.concat(), c.concat(), true),
                (r[..3].concat(), c[..3].concat(), false),
                (
                    r[..3].concat() + &half(&half(&r[3])),
                    c[..3].concat(),
                    false,
                ),
                (
                    r[..3].concat() + "ff" + &half(&r[3]) + "\n",
                    c[..3].concat(),
                    false,
                ),
                (first.clone(), c[..2].concat(), false),
                (String::new(), String::new(), false),
            ] {
                let mut before = ReadBefore::default();
                hold(first.clone(), c[..3].concat());
                assert_eq!(opened(&mut before), (looking, false));
                hold(records, checkpoints);
                assert_eq!(opened(&mut before).1, !stays, "{looking}");
            }
            // what the second reading added counts at the third
            let mut before = ReadBefore::default();
            for (n, stays) in [(3, true), (4, true), (3, false)] {
                hold(r[..n].concat(), c[..n].concat());
                assert_eq!(opened(&mut before), (stays, !stays));
            }
            // half a checkpoint line may be moved aside; the record it was for is held by itself
            let mut before = ReadBefore::default();
            hold(r[..4].concat(), c[..3].concat() + &half(&c[3]));
            assert_eq!(opened(&mut before), (false, false));
            hold(r[..4].concat(), c[..3].concat());
            assert!(!opened(&mut before).1, "{looking}");
            hold(r[..4].concat(), c[..4].concat());
            assert_eq!(opened(&mut before), (true, false));
            // the folder itself is gone
            fs::rename(&d, d.with_extension("away")).unwrap();
            assert_eq!(opened(&mut before), (false, true));
        }
    }

    /// A look at the first `records` records and `checkpoints` checkpoints, and `cut` after them; meanwhile the writer goes on until
    /// 10 records stand under 9 checkpoints. Records, checkpoints, whether a line was cut.
    fn looked(tag: &str, records: usize, checkpoints: usize, half: bool) -> (usize, usize, bool) {
        let (d, r, c) = ledger(tag, 10);
        let mut there = r[..records].concat();
        if half {
            there.push_str(&r[records][..9]);
        }
        fs::write(d.join("records.log"), &there).unwrap();
        fs::write(d.join("checkpoints.log"), c[..checkpoints].concat()).unwrap();
        let at = d.clone();
        STEP.with(|s| {
            *s.borrow_mut() = Some(Box::new(move || {
                fs::write(at.join("records.log"), r.concat()).unwrap();
                fs::write(at.join("checkpoints.log"), c[..9].concat()).unwrap();
            }));
        });
        let (store, cut) = FileStore::look(&d).unwrap().unwrap();
        assert!(store.files_changed());
        let root = store.root_of_first(store.len());
        assert_eq!(root, entropa_core::merkle::root(&store.core.leaves));
        (store.len(), store.checkpoints().len(), cut)
    }

    #[test]
    fn lo1_records_that_come_during_a_look_are_left_to_the_next_one() {
        assert_eq!(looked("level", 5, 5, false), (5, 5, false));
        assert_eq!(looked("waits", 6, 5, false), (6, 5, false));
        assert_eq!(looked("two", 7, 5, false), (7, 5, false));
    }

    #[test]
    fn lo2_a_line_that_was_cut_when_the_look_began_stays_cut_for_it() {
        assert_eq!(looked("cut", 5, 5, true), (5, 5, true));
        assert_eq!(looked("waits-and-cut", 6, 5, true), (6, 5, true));
    }

    /// A look at 5 checkpoints and `waiting` records above them; when it has begun, the writer goes on by `steps` checkpoints and records.
    fn overtaken(tag: &str, waiting: usize, steps: usize) -> (usize, usize, bool) {
        let (d, r, c) = ledger(tag, 12);
        let hold = |d: &Path, n: usize| {
            fs::write(d.join("records.log"), r[..n + waiting].concat()).unwrap();
            fs::write(d.join("checkpoints.log"), c[..n].concat()).unwrap();
        };
        hold(&d, 5);
        let (at, r, c) = (d.clone(), r.clone(), c.clone());
        BEGUN.with(|s| {
            *s.borrow_mut() = Some(Box::new(move || {
                fs::write(at.join("records.log"), r[..5 + steps + waiting].concat()).unwrap();
                fs::write(at.join("checkpoints.log"), c[..5 + steps].concat()).unwrap();
            }));
        });
        let (store, cut) = FileStore::look(&d).unwrap().unwrap();
        (store.len(), store.checkpoints().len(), cut)
    }

    /// Two records always wait: a checkpoint that comes when the look has begun must not make them look like one, nor two of them like none.
    #[test]
    fn lo4_a_look_shows_both_files_as_they_were_at_one_moment() {
        let mut wrong = Vec::new();
        for (tag, waiting, steps) in [
            ("two-one", 2, 1),
            ("two-two", 2, 2),
            ("one-one", 1, 1),
            ("one-three", 1, 3),
            ("none-one", 0, 1),
        ] {
            let got = overtaken(tag, waiting, steps);
            if got != (5 + waiting, 5, false) {
                wrong.push((tag, got));
            }
        }
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    /// Steps that come while the two lengths are taken: they are taken again, until nothing came between.
    #[test]
    fn lo5_the_two_lengths_are_taken_again_when_a_checkpoint_comes_between() {
        let (d, r, c) = ledger("measured", 12);
        let hold = |n: usize, half: &str| {
            let (d, r, c) = (d.clone(), r.clone(), c.clone());
            let half = half.to_string();
            Box::new(move || {
                fs::write(d.join("records.log"), r[..n + 2].concat()).unwrap();
                fs::write(d.join("checkpoints.log"), c[..n].concat() + &half).unwrap();
            }) as Step
        };
        hold(5, "")();
        // the last one is done first: two steps between the lengths, then a checkpoint line that is half there, then the whole of it
        let steps = vec![hold(8, ""), hold(7, &c[7][..40]), hold(7, ""), hold(6, "")];
        MEASURING.with(|s| *s.borrow_mut() = steps);
        let (store, cut) = FileStore::look(&d).unwrap().unwrap();
        assert_eq!(
            (store.len(), store.checkpoints().len(), cut),
            (10, 8, false)
        );
        assert!(MEASURING.with(|s| s.borrow().is_empty()));
    }

    /// A file that holds less than was measured is another file: what is left of it could look level, and is no answer.
    #[test]
    fn lo7_a_file_that_got_shorter_since_it_was_measured_ends_the_look() {
        for (file, left) in [("records.log", 5), ("checkpoints.log", 4)] {
            let (d, r, c) = ledger(&format!("shorter-{left}"), 6);
            fs::write(d.join("records.log"), r[..6].concat()).unwrap();
            fs::write(d.join("checkpoints.log"), c[..5].concat()).unwrap();
            let text = if left == 5 { &r } else { &c }[..left].concat();
            let at = d.join(file);
            BEGUN.with(|s| {
                *s.borrow_mut() = Some(Box::new(move || fs::write(at, text).unwrap()));
            });
            assert!(FileStore::look(&d).is_err(), "{file}");
        }
    }

    /// A file whose length cannot be asked is not an empty one: when it can be read again a moment later, no byte of it is missing unsaid.
    #[cfg(unix)]
    #[test]
    fn lo8_a_length_that_cannot_be_asked_is_not_zero() {
        let (d, r, c) = ledger("no-length", 6);
        let names = [d.join("records.log"), d.join("checkpoints.log")];
        let whole = || {
            for (at, text) in names.iter().zip([r[..6].concat(), c[..6].concat()]) {
                let _ = fs::remove_file(at);
                fs::write(at, text).unwrap();
            }
        };
        whole();
        let to_none = names.clone();
        MEASURING.with(|s| {
            s.borrow_mut().push(Box::new(move || {
                for at in &to_none {
                    fs::remove_file(at).unwrap();
                    #[cfg(unix)]
                    std::os::unix::fs::symlink(at, at).unwrap();
                }
            }));
        });
        let (back, text) = (names.clone(), [r[..6].concat(), c[..6].concat()]);
        BEGUN.with(|s| {
            *s.borrow_mut() = Some(Box::new(move || {
                for (at, text) in back.iter().zip(text) {
                    fs::remove_file(at).unwrap();
                    fs::write(at, text).unwrap();
                }
            }));
        });
        let counted = FileStore::look(&d).map(|l| l.map(|(store, _)| store.len()));
        BEGUN.with(|s| s.borrow_mut().take());
        assert!(counted.is_err(), "{counted:?}");
    }

    /// A checkpoint line that stays cut is no moment, and never taken for the ledger before it.
    #[test]
    fn lo6_half_a_checkpoint_line_that_stays_ends_the_look() {
        let (d, r, c) = ledger("half", 6);
        fs::write(d.join("records.log"), r[..6].concat()).unwrap();
        fs::write(d.join("checkpoints.log"), c[..5].concat() + &c[5][..40]).unwrap();
        assert_eq!(FileStore::moment(&d, 3).unwrap(), None);
        assert!(FileStore::look(&d).is_err());
    }

    #[test]
    fn lo3_the_sealed_part_is_a_ledger_of_that_length() {
        let (d, r, c) = ledger("part", 9);
        for n in 1..9 {
            fs::write(d.join("records.log"), r[..n + 1].concat()).unwrap();
            fs::write(d.join("checkpoints.log"), c[..n].concat()).unwrap();
            let (store, _) = FileStore::look(&d).unwrap().unwrap();
            let part = store.sealed_part();
            assert_eq!((part.len(), part.newer_records()), (n, true));
            for m in 1..=n {
                let root = entropa_core::merkle::root(&part.core.leaves[..m]);
                assert_eq!(part.root_of_first(m), root, "{m} of {n}");
            }
        }
    }
}

#[cfg(test)]
mod warm_tests {
    use super::*;
    use entropa_core::merkle::root as merkle_root;

    #[test]
    fn w_the_frontier_root_equals_the_from_scratch_root_for_every_size_up_to_300() {
        let mut f = Vec::new();
        let mut leaves = Vec::new();
        for n in 0..300usize {
            let leaf = leaf_hash(format!("rec-{n}").as_bytes());
            let before = WarmWriter::root_of(&f);
            assert_eq!(before, merkle_root(&leaves), "size {n}");
            WarmWriter::push_leaf(&mut f, n, leaf);
            leaves.push(leaf);
        }
        assert_eq!(WarmWriter::root_of(&f), merkle_root(&leaves));
    }
}

#[cfg(test)]
mod prefix_tests {
    use super::*;
    use entropa_core::merkle::root as merkle_root;

    fn core(n: usize) -> Core {
        let mut c = Core::default();
        for i in 0..n {
            c.push(format!("rec-{i}").as_bytes());
        }
        c
    }

    #[test]
    fn d1_prefix_root_equals_the_from_scratch_root_for_every_size_up_to_300() {
        let c = core(300);
        for m in 1..=300 {
            assert_eq!(c.prefix_root(m), merkle_root(&c.leaves[..m]), "size {m}");
        }
    }

    #[test]
    fn d3_prefix_root_refuses_sizes_outside_one_to_len() {
        let c = core(10);
        assert_eq!(c.prefix_root(0), None);
        assert_eq!(c.prefix_root(11), None);
        assert!(c.prefix_root(10).is_some());
    }

    #[test]
    fn d2_prefix_root_equals_the_from_scratch_root_for_random_sizes_up_to_20000() {
        let c = core(20_000);
        let mut x = 20_261_215u64;
        for _ in 0..2_000 {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let m = 1 + ((x >> 33) as usize) % 20_000;
            assert_eq!(c.prefix_root(m), merkle_root(&c.leaves[..m]), "size {m}");
        }
        // the sizes around the powers of two
        for k in 1..15u32 {
            for m in [(1usize << k) - 1, 1 << k, (1 << k) + 1] {
                assert_eq!(c.prefix_root(m), merkle_root(&c.leaves[..m]), "size {m}");
            }
        }
    }
}

#[cfg(all(test, unix))]
mod quicker_writer_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::{take_lock_2, take_writer_lock, writer_lock, FileStore, LOCK};
    use crate::header::{HEADER_FILE, RECORDS_2_HEADER};
    use crate::switch::tests::Folder;
    use std::fs;
    use std::path::Path;

    /// What another writer's whole switch does to the folder: the lock just taken is then of a file that has no name any more.
    fn another_switches(d: &Path) {
        fs::write(d.join(HEADER_FILE), RECORDS_2_HEADER).unwrap();
        fs::remove_file(d.join(LOCK)).unwrap();
        fs::create_dir(d.join(LOCK)).unwrap();
    }

    type Step = Box<dyn FnOnce()>;
    thread_local! {
        static STEP: std::cell::RefCell<Option<Step>> = const { std::cell::RefCell::new(None) };
    }
    /// What another program does when this thread has put the lock folder in its place and does not hold the lock in it yet.
    pub(super) fn folder_is_there() {
        let step = STEP.with(|s| s.borrow_mut().take());
        if let Some(step) = step {
            step();
        }
    }
    fn then(step: impl FnOnce() + 'static) {
        STEP.with(|s| *s.borrow_mut() = Some(Box::new(step)));
    }
    fn to_change(tag: &str) -> (Folder, FileStore) {
        let d = Folder::new(tag);
        let store = FileStore::open_to_switch(&d, "00").unwrap();
        (d, store)
    }

    #[test]
    fn a_change_waits_for_who_only_looked_at_the_new_lock() {
        let (d, mut store) = to_change("change-waits");
        let at = d.to_path_buf();
        then(move || {
            let held = take_lock_2(&at, || ()).unwrap();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(500));
                drop(held);
            });
        });
        store.switch_to_version_2().unwrap();
        assert!(take_lock_2(&d, || ()).is_err(), "two writers at once");
    }

    /// It waits for more than 4.5 seconds and for less than 20: the holder lets go after the one or after the other.
    #[test]
    fn a_change_whose_new_lock_stays_held_gives_up_in_the_end() {
        for (held_for, taken) in [(4_500, true), (20_000, false)] {
            let (d, mut store) = to_change("change-held");
            let at = d.to_path_buf();
            let (done, wait) = std::sync::mpsc::channel::<()>();
            let holder = std::rc::Rc::new(std::cell::RefCell::new(None));
            let keep = holder.clone();
            then(move || {
                let held = take_lock_2(&at, || ()).unwrap();
                *keep.borrow_mut() = Some(std::thread::spawn(move || {
                    let _ = wait.recv_timeout(std::time::Duration::from_millis(held_for));
                    drop(held);
                }));
            });
            let r = store.switch_to_version_2();
            assert_eq!(r.is_ok(), taken, "{held_for}: {r:?}");
            if let Err(e) = r {
                assert!(format!("{e:?}").contains("open elsewhere"), "{e:?}");
            }
            // the next one finishes it
            drop(store);
            let _ = done.send(());
            holder.borrow_mut().take().unwrap().join().unwrap();
            let mut store = FileStore::open_to_switch(&d, "00").unwrap();
            store.switch_to_version_2().unwrap();
        }
    }

    /// Whoever got between wrote into the ledger: the change goes on with nothing it read before.
    #[test]
    fn a_change_that_was_overtaken_by_a_whole_write_writes_nothing() {
        for file in ["records.log", "checkpoints.log"] {
            let (d, mut store) = to_change("change-overtaken");
            let at = d.join(file);
            then(move || fs::write(at, "another program's line\n").unwrap());
            let e = store.switch_to_version_2().unwrap_err();
            assert!(
                format!("{e:?}").contains("give the same command again"),
                "{file}: {e:?}"
            );
        }
    }

    /// Also when what it wrote is as long as what was there: a last line is compared by its bytes.
    #[test]
    fn a_change_that_was_overtaken_by_a_line_of_the_same_length_writes_nothing() {
        for file in ["records.log", "checkpoints.log"] {
            let (d, mut store) = to_change("change-same-length");
            let at = d.join(file);
            fs::write(&at, "line 1\nline 2\n").unwrap();
            then(move || fs::write(at, "line 1\nline 3\n").unwrap());
            let e = store.switch_to_version_2().unwrap_err();
            assert!(
                format!("{e:?}").contains("give the same command again"),
                "{file}: {e:?}"
            );
        }
    }

    /// The writer that is kept, when a copy of the ledger lost the folder: it puts one back, and can be overtaken there as well.
    #[test]
    fn a_kept_writer_that_was_overtaken_by_a_whole_write_writes_nothing() {
        let (d, mut store) = to_change("kept-overtaken");
        store.switch_to_version_2().unwrap();
        store
            .count_owner_rules(|k| k == crate::Kind::PlatinumDecision)
            .unwrap();
        let mut warm = store.into_warm_2().unwrap();
        warm.release();
        fs::remove_dir_all(d.join(LOCK)).unwrap();
        fs::write(d.join(LOCK), "").unwrap();
        assert!(warm.resume().unwrap());
        let at = d.join("records.log");
        then(move || fs::write(at, "another program's line\n").unwrap());
        let e = warm.close_to_version_1().unwrap_err();
        assert!(
            format!("{e:?}").contains("give the same command again"),
            "{e:?}"
        );
    }

    #[test]
    fn who_is_overtaken_by_a_switch_while_opening_still_keeps_every_other_writer_out() {
        let d = Folder::new("quicker-open");
        let store = FileStore::to_switch(&d, "00", || another_switches(&d)).unwrap();
        assert!(take_lock_2(&d, || ()).is_err(), "two writers at once");
        drop(store);
        take_lock_2(&d, || ()).unwrap();
    }

    #[test]
    fn a_lock_on_a_file_that_was_just_replaced_is_not_taken_for_the_ledgers() {
        let d = Folder::new("quicker-lock");
        fs::write(d.join(LOCK), "").unwrap();
        let lock = take_lock_2(&d, || another_switches(&d)).unwrap();
        assert!(take_lock_2(&d, || ()).is_err(), "two writers at once");
        drop(lock);
        take_lock_2(&d, || ()).unwrap();
    }

    #[test]
    fn a_header_written_between_the_look_and_the_lock_keeps_a_version_1_writer_out() {
        let d = Folder::new("quicker-3");
        drop(writer_lock(&d, || ()).unwrap());
        // the other writer stops before it puts the folder there
        let header = || fs::write(d.join(HEADER_FILE), RECORDS_2_HEADER).unwrap();
        let e = writer_lock(&d, header).unwrap_err();
        assert!(
            format!("{e:?}").contains("holds version 2 records"),
            "{e:?}"
        );
        assert!(d.join(LOCK).is_file());
        assert!(take_writer_lock(&d).is_err());
        // it gave the lock up again: the writer that finishes the change gets it
        take_lock_2(&d, || ()).unwrap();
    }
}
