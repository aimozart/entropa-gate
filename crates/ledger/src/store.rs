//! The append-only ledger store: a shared core with a file-backed and an in-memory front.

use crate::LedgerError;
use entropa_core::anchor::{AnyCheckpoint, CheckpointV2};
use entropa_core::merkle::{leaf_hash, node_hash, Hash};
use entropa_core::transparency_log::Checkpoint;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const MAX_RECORD_BYTES: usize = 64 * 1024;
const MAX_WITNESS_BYTES: usize = 64 * 1024;

/// An append-only ledger store: records, checkpoints and witness statements. There is no way to
/// change or remove what was written.
pub trait LedgerStore {
    /// Append a record (the bytes of a log record); returns its index.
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
        if matches!(self.checkpoints.last(), Some(AnyCheckpoint::V2(_))) {
            return Err(LedgerError::Invalid(
                "a v1 checkpoint cannot follow a v2 checkpoint".into(),
            ));
        }
        Ok(())
    }

    /// A v2 checkpoint: the counter is the previous v2 counter plus one (1 for the first, which may follow v1 ones), `prev` is the chain digest of the previous v2 checkpoint (zero for the first).
    fn check_checkpoint_v2(&self, cp: &CheckpointV2) -> Result<(), LedgerError> {
        self.check_parts(cp.size, cp.root)?;
        let (want_counter, want_prev) = match self.checkpoints.last() {
            Some(AnyCheckpoint::V2(p)) => (p.counter + 1, p.chain_digest()),
            _ => (1, [0u8; 32]),
        };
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
            })
            .collect()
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
        Core::check_witness(s)?;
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
    /// The writer's handle on `.lock`, which carries the lock (closing it releases the lock); None for a reader.
    _lock: Option<fs::File>,
    core: Core,
    read_only: bool,
    repairs: Vec<String>,
}

/// The bytes after the last newline of `bytes`, when the file does not end with one: (length kept, the cut tail).
fn cut_tail(bytes: &[u8]) -> Option<(usize, &[u8])> {
    if bytes.is_empty() || bytes.ends_with(b"\n") {
        return None;
    }
    let keep = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    Some((keep, &bytes[keep..]))
}

/// Take the writer lock on `dir/.lock`: refused at once if another handle holds it.
fn take_writer_lock(dir: &Path) -> Result<fs::File, LedgerError> {
    // read and write access: Windows can lock only a handle opened for reading or writing; the file holds no data
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(".lock"))
        .map_err(io)?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(fs::TryLockError::WouldBlock) => Err(LedgerError::Io(
            "the store is open elsewhere (another writer holds its lock file)".into(),
        )),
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

fn io(e: std::io::Error) -> LedgerError {
    LedgerError::Io(format!("{:?}", e.kind()))
}

fn corrupt(what: &str) -> LedgerError {
    LedgerError::Corrupt(what.to_string())
}

fn lines(path: &Path) -> Result<Vec<String>, LedgerError> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io(e)),
    };
    if !text.is_empty() && !text.ends_with('\n') {
        return Err(corrupt("file ends with a partial line"));
    }
    Ok(text.lines().map(str::to_string).collect())
}

impl FileStore {
    /// Open or create the store in `dir`. Fails if another writer holds the lock, or if the records no longer match
    /// the stored checkpoints. A last line cut off without its newline is first saved aside and dropped (see `repairs`),
    /// unless a stored checkpoint counts it, which fails.
    pub fn open(dir: &Path) -> Result<FileStore, LedgerError> {
        fs::create_dir_all(dir).map_err(io)?;
        let lock = take_writer_lock(dir)?;
        let mut store = FileStore {
            dir: dir.to_path_buf(),
            _lock: Some(lock),
            core: Core::default(),
            read_only: false,
            repairs: Vec::new(),
        };
        store.repair_cut_tails()?;
        store.load()?;
        Ok(store)
    }

    /// Open an EXISTING store for reading only: no directory is created, no lock file is written or removed, and every write is refused. It works on read-only
    /// media and while a writer holds the store (a reader sees the files as they were when it loaded; a half-written last line is refused like in `open`).
    pub fn open_read_only(dir: &Path) -> Result<FileStore, LedgerError> {
        if !dir.is_dir() {
            return Err(LedgerError::Io("the store directory does not exist".into()));
        }
        let mut store = FileStore {
            dir: dir.to_path_buf(),
            _lock: None, // a read-only store never creates, locks or removes the lock file (test ro3 pins that)
            core: Core::default(),
            read_only: true,
            repairs: Vec::new(),
        };
        store.load()?;
        Ok(store)
    }

    /// What the writer open repaired, one line each (empty when nothing was cut off).
    pub fn repairs(&self) -> &[String] {
        &self.repairs
    }

    /// WRITER open only: a last line that a crash or a full disk cut off (no newline at the end) of `records.log` or
    /// `checkpoints.log` is saved to `<file>.partial-<n>` (synced) and then dropped. A cut record line that a stored checkpoint
    /// counts (an acknowledged record was damaged) is refused, and nothing is changed.
    fn repair_cut_tails(&mut self) -> Result<(), LedgerError> {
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
        if let Some((keep, _)) = rec_cut {
            let whole = records[..keep].iter().filter(|b| **b == b'\n').count();
            let cp_keep = cp_cut.map_or(checkpoints.len(), |(k, _)| k);
            let text = std::str::from_utf8(&checkpoints[..cp_keep])
                .map_err(|_| corrupt("a checkpoint line is not text"))?;
            for line in text.lines() {
                let size = match crate::raw::parse_checkpoint_text(line)? {
                    AnyCheckpoint::V1(c) => c.size,
                    AnyCheckpoint::V2(c) => c.size,
                };
                if size > whole {
                    return Err(corrupt("a cut record line is counted by a checkpoint"));
                }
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
            let w = OpenOptions::new()
                .write(true)
                .open(self.dir.join(file))
                .map_err(io)?;
            w.set_len(keep as u64).map_err(io)?;
            w.sync_all().map_err(io)?;
            self.repairs.push(format!(
                "dropped a partial last line of {file} ({} bytes, cut off by a crash or a full disk), saved to {side}",
                tail.len()
            ));
        }
        Ok(())
    }

    /// WRITER only: set aside the whole record lines after the first `keep`, which a crash between a record line and its
    /// checkpoint leaves behind (written, never acknowledged). Their bytes are saved first to `records.log.uncovered-<n>`
    /// (synced), then they are dropped. A record the last checkpoint covers is never set aside (refused), a checkpoint is never
    /// touched, and a read-only store refuses. Returns one line saying what was set aside, or None when nothing was.
    pub fn set_aside_records_after(&mut self, keep: usize) -> Result<Option<String>, LedgerError> {
        if self.read_only {
            return Err(LedgerError::Io("the store is open read-only".into()));
        }
        let covered = match self.core.checkpoints.last() {
            Some(AnyCheckpoint::V1(c)) => c.size,
            Some(AnyCheckpoint::V2(c)) => c.size,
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
        let path = self.dir.join("records.log");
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
        if !tail.ends_with(b"\n") || tail.iter().filter(|b| **b == b'\n').count() != n - keep {
            return Err(corrupt("the record file does not match the store"));
        }
        let mut k = 1;
        let (side, mut f) = loop {
            let side = format!("records.log.uncovered-{k}");
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(self.dir.join(&side))
            {
                Ok(f) => break (side, f),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => k += 1,
                Err(e) => return Err(io(e)),
            }
        };
        // the bytes are kept before anything is dropped
        f.write_all(tail).map_err(io)?;
        f.sync_all().map_err(io)?;
        let w = OpenOptions::new().write(true).open(&path).map_err(io)?;
        w.set_len(off as u64).map_err(io)?;
        w.sync_all().map_err(io)?;
        self.core = Core::default();
        self.load()?;
        Ok(Some(format!(
            "set aside {} record(s) written but never covered by a checkpoint (never acknowledged), saved to {side}",
            n - keep
        )))
    }

    fn load(&mut self) -> Result<(), LedgerError> {
        for line in lines(&self.dir.join("records.log"))? {
            if line.bytes().any(|b| b.is_ascii_uppercase()) {
                return Err(corrupt("a record line is not lower-case hex"));
            }
            let bytes = hex::decode(&line).map_err(|_| corrupt("a record line is not hex"))?;
            Core::check_record(&bytes)
                .map_err(|_| corrupt("a stored record is empty or too large"))?;
            self.core.push(&bytes);
        }
        for line in lines(&self.dir.join("checkpoints.log"))? {
            match crate::raw::parse_checkpoint_text(&line)? {
                AnyCheckpoint::V2(cp) => {
                    self.core
                        .check_checkpoint_v2(&cp)
                        .map_err(|_| corrupt("a checkpoint does not match the records"))?;
                    self.core.checkpoints.push(AnyCheckpoint::V2(cp));
                }
                AnyCheckpoint::V1(cp) => {
                    self.core
                        .check_checkpoint(&cp)
                        .map_err(|_| corrupt("a checkpoint does not match the records"))?;
                    self.core.checkpoints.push(AnyCheckpoint::V1(cp));
                }
            }
        }
        for line in lines(&self.dir.join("witnesses.log"))? {
            Core::check_witness(&line).map_err(|_| corrupt("a witness line is not valid"))?;
            self.core.witnesses.push(line);
        }
        Ok(())
    }

    fn write_line(&self, file: &str, line: &str) -> Result<(), LedgerError> {
        if self.read_only {
            return Err(LedgerError::Io("the store is open read-only".into()));
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join(file))
            .map_err(io)?;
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
        }
        f.write_all(format!("{line}\n").as_bytes()).map_err(io)?;
        f.sync_data().map_err(io)
    }
}

impl LedgerStore for FileStore {
    fn append(&mut self, record: &[u8]) -> Result<usize, LedgerError> {
        Core::check_record(record)?;
        self.write_line("records.log", &hex::encode(record))?;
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
        Core::check_witness(s)?;
        self.write_line("witnesses.log", s)?;
        self.core.witnesses.push(s.to_string());
        Ok(())
    }
    fn witnesses(&self) -> Vec<String> {
        self.core.witnesses.clone()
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
