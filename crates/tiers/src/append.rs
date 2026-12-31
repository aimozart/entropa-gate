//! LEDGER-INCREMENTAL (a stage record (not published)): `IncrementalLedger` appends to the evidence-ledger files (`records.log`, `checkpoints.log`, the format `entropa_ledger::FileStore`
//! reads and the unchanged verifier checks) without replaying them: it keeps the Merkle frontier and a fingerprint of both files between writes, and reads the files again when one is another.
//! The checkpoint is signed BEFORE any byte is written; a record that a kill left without its checkpoint is set aside at the next write, never signed over; a persistent OS lock (released
//! when a process dies) serialises writers.

use entropa_core::key_read::{open_lock, HeldLock};
use entropa_core::transparency_log::{decode_record, encode_record, Checkpoint, TransparencyLog};
use entropa_core::{CheckpointSigner, SignError};
use entropa_ledger::{
    encode_event, fingerprint, sign_event, verify_event, EventFields, Fingerprint,
};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Test hooks: stop at a chosen point of a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failpoint {
    /// Return an error after the record line is written and before the checkpoint line.
    AfterRecord,
    /// Abort the process after the record line is written and before the checkpoint line.
    AbortAfterRecord,
}

/// A borrowed signer behind a trait object, usable where a sized signer is expected.
pub(crate) struct Dyn<'a>(pub(crate) &'a dyn CheckpointSigner);
impl CheckpointSigner for Dyn<'_> {
    fn algorithm(&self) -> &'static str {
        self.0.algorithm()
    }
    fn pubkey_hex(&self) -> String {
        self.0.pubkey_hex()
    }
    fn try_sign_hex(&self, msg: &[u8]) -> Result<String, SignError> {
        self.0.try_sign_hex(msg)
    }
}

struct State {
    tlog: TransparencyLog,
    /// Both files as this writer left them.
    left: Files,
    /// Appends since the files were read and checked whole.
    appends: u32,
}

/// `records.log` and `checkpoints.log`: length, file identity, modification time and last line of each.
type Files = [Option<Fingerprint>; 2];

/// An open writer reads and checks both files whole again after this many appends, whatever their fingerprints say: a change of an older
/// line that keeps the length and has the modification time put back shows nowhere else.
const FULL_CHECK_EVERY: u32 = 1000;

/// An append-only writer for `DIR/evidence-ledger` that keeps the Merkle frontier between writes.
pub struct IncrementalLedger {
    dir: PathBuf,
    signer: Box<dyn CheckpointSigner>,
    failpoint: Option<Failpoint>,
    lock_timeout: Duration,
    state: Mutex<Option<State>>,
    checked: Mutex<Option<Checked>>,
    set_aside: Mutex<Vec<String>>,
}

/// The beginning of `checkpoints.log` whose every line was found good: its length and the hash of its bytes. Whether a line is good
/// depends on its bytes alone, so the same bytes need no second look, whichever file they stand in.
#[derive(Clone, Copy)]
struct Checked {
    len: usize,
    hash: blake3::Hash,
}

/// The record of a line, which must be as this program writes it: the readers take no other.
fn record_of(line: &str) -> Result<Vec<u8>, String> {
    hex::decode(line)
        .ok()
        .filter(|b| !b.is_empty() && hex::encode(b) == line)
        .ok_or_else(|| "a record line is not lower-case hex: a person must look at it".to_string())
}

fn io(what: &str, e: std::io::Error) -> String {
    format!("{what}: {:?}", e.kind())
}

impl IncrementalLedger {
    /// A writer for the evidence ledger of the node directory `dir`, signing checkpoints with `signer`.
    pub fn new(dir: PathBuf, signer: Box<dyn CheckpointSigner>) -> Self {
        IncrementalLedger {
            dir,
            signer,
            failpoint: None,
            lock_timeout: Duration::from_secs(20),
            state: Mutex::new(None),
            checked: Mutex::new(None),
            set_aside: Mutex::new(Vec::new()),
        }
    }
    /// The same writer waiting at most `t` for the writer lock (default 20 s).
    pub fn with_lock_timeout(mut self, t: Duration) -> Self {
        self.lock_timeout = t;
        self
    }
    /// The same writer with a failpoint set.
    pub fn with_failpoint(mut self, f: Failpoint) -> Self {
        self.failpoint = Some(f);
        self
    }
    fn ledger_dir(&self) -> PathBuf {
        self.dir.join("evidence-ledger")
    }

    fn lock(&self) -> Result<(HeldLock, HeldLock), String> {
        let d = self.ledger_dir();
        entropa_ledger::durable::create_dir_durably(&d).map_err(|e| io("create dir", e))?;
        let at = d.join(".append.lock");
        let f = open_lock(&at, || {
            std::fs::OpenOptions::new()
                .create_new(true)
                .append(true)
                .open(&at)
        })
        .map_err(|e| io("lock file", e))?;
        let start = Instant::now();
        loop {
            match f.try_lock() {
                Ok(()) => break,
                Err(_) if start.elapsed() < self.lock_timeout => {
                    std::thread::sleep(Duration::from_millis(2))
                }
                Err(_) => return Err("the ledger is locked by another writer".into()),
            }
        }
        let f = HeldLock::of(f);
        // the FileStore writer lock: while the node (or anything else) has the store open, wait a little, then refuse;
        // it is held until this append ends, so no FileStore writer can open the store in the middle of it.
        // Read and write access: Windows can lock only a handle opened for reading or writing.
        let at = d.join(".lock");
        let store = open_lock(&at, || {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&at)
        })
        .map_err(|e| io("store lock file", e))?;
        let start = Instant::now();
        loop {
            match store.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock)
                    if start.elapsed() < Duration::from_millis(500) =>
                {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    return Err(
                        "the store is open elsewhere (another writer holds its lock file)".into(),
                    )
                }
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(format!("cannot take the store's lock ({:?})", e.kind()))
                }
            }
        }
        Ok((f, HeldLock::of(store)))
    }

    fn files_now(&self) -> Result<Files, String> {
        let d = self.ledger_dir();
        let of = |n: &str| fingerprint(&d.join(n)).map_err(|e| format!("{n}: {e:?}"));
        Ok([of("records.log")?, of("checkpoints.log")?])
    }

    /// What this writer set aside so far, one line for each record: a record that a stopped writer left without its checkpoint, so that
    /// nobody was told it is recorded. Its bytes are in the file the line names.
    pub fn set_aside(&self) -> Vec<String> {
        self.set_aside
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Both files can be written, looked at before anything is saved, cut or written: a caller that asks again and again while one cannot
    /// leaves nothing behind. A file that is not there is made by the first append.
    fn check_writable(&self) -> Result<(), String> {
        for n in ["records.log", "checkpoints.log"] {
            let at = self.ledger_dir().join(n);
            match std::fs::OpenOptions::new().append(true).open(at) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(io(n, e)),
            }
        }
        Ok(())
    }

    /// Read both files into a fresh state; a record without a checkpoint is set aside.
    fn rebuild(&self) -> Result<(State, bool), String> {
        let d = self.ledger_dir();
        let read = |n: &str| -> Result<String, String> {
            match std::fs::read_to_string(d.join(n)) {
                Ok(t) if !t.is_empty() && !t.ends_with('\n') => Err(format!(
                    "{n} ends with a partial line: a person must look at it"
                )),
                Ok(t) => Ok(t),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
                Err(e) => Err(io(n, e)),
            }
        };
        let (rec_text, cp_text) = (read("records.log")?, read("checkpoints.log")?);
        self.check_lines(&cp_text)?;
        let last: Option<Checkpoint> = match cp_text.lines().last() {
            Some(l) => Some(
                serde_json::from_str(l)
                    .map_err(|_| "a checkpoint line is not valid".to_string())?,
            ),
            None => None,
        };
        let covered = last.as_ref().map_or(0, |c| c.size);
        // this writer writes version 1 records only, and none may stand after a version 2 record
        let last_record = covered.checked_sub(1).and_then(|i| rec_text.lines().nth(i));
        if entropa_ledger::header::says_records_2(&d).map_err(|e| format!("{e:?}"))?
            || last_record
                .and_then(|l| hex::decode(l).ok())
                .is_some_and(|r| entropa_ledger::is_version_2(&r))
        {
            return Err(entropa_ledger::HOLDS_VERSION_2.into());
        }
        // the last checkpoint must sign exactly the records it covers, with this writer's key: an edit to the records, a
        // checkpoint by another key or a damaged signature is refused here, before anything is signed over it
        let mut tlog = TransparencyLog::new();
        let mut root_at_covered = None;
        // not `lines`, which takes a carriage return away
        for line in rec_text.split_terminator('\n') {
            tlog.append(&record_of(line)?);
            if tlog.len() == covered {
                root_at_covered = tlog.root();
            }
        }
        if covered > tlog.len() {
            return Err("the last checkpoint covers more records than exist".into());
        }
        if let Some(cp) = &last {
            if covered > 0 && root_at_covered != Some(cp.root) {
                return Err(
                    "the last checkpoint does not match the records it covers: a person must look at it".into(),
                );
            }
            if !cp.verify_signature(&self.signer.pubkey_hex()) {
                return Err(
                    "the last checkpoint is not signed by this writer's key: a person must look at it".into(),
                );
            }
        }
        let repaired = tlog.len() > covered;
        if repaired {
            self.check_uncovered(&rec_text, covered)?;
            let side = entropa_ledger::set_lines_aside(&d, covered, 1, true)
                .map_err(|e| format!("records.log: {e:?}"))?;
            self.set_aside
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(format!(
                    "set aside 1 record written but never covered by a checkpoint (never acknowledged), saved to {side}"
                ));
            tlog = TransparencyLog::new();
            for line in rec_text.split_terminator('\n').take(covered) {
                tlog.append(&record_of(line)?);
            }
        }
        Ok((
            State {
                tlog,
                left: self.files_now()?,
                appends: 0,
            },
            repaired,
        ))
    }

    /// Every checkpoint line, not only the last one that is signed on over, must be one the readers take: any other would make the
    /// ledger unreadable. Lines this writer has checked before are compared by their hash and not taken apart again; if one byte of
    /// them is another, every line is checked.
    fn check_lines(&self, text: &str) -> Result<(), String> {
        // a poisoned lock holds what was set before: it is written in one step, after every line was found good
        let mut checked = self.checked.lock().unwrap_or_else(|e| e.into_inner());
        let known = checked
            .filter(|c| {
                let begins = text.as_bytes().get(..c.len);
                begins.is_some_and(|b| blake3::hash(b) == c.hash)
            })
            .map_or(0, |c| c.len);
        // what was checked ends with a line end, so the rest begins with a new line
        for l in text.get(known..).unwrap_or(text).split_terminator('\n') {
            entropa_ledger::check_checkpoint_line(l).map_err(|_| {
                "a checkpoint line is not valid, or not in the form this program writes: a person must look at it"
                    .to_string()
            })?;
        }
        *checked = Some(Checked {
            len: text.len(),
            hash: blake3::hash(text.as_bytes()),
        });
        Ok(())
    }

    /// What stands after the `covered` records of the last checkpoint is set aside only when it is what a stop between a
    /// record line and its checkpoint leaves: one record, an event signed with this writer's key, encoded as this writer
    /// encodes it, and not a record that is covered already. It is never signed over: nobody was told that it is recorded, and a
    /// genuine record of this key may have been put there from elsewhere.
    fn check_uncovered(&self, rec_text: &str, covered: usize) -> Result<(), String> {
        let look = |what: &str| Err(format!("{what}: a person must look at it"));
        let mut tail = rec_text.lines().skip(covered);
        let (Some(line), None) = (tail.next(), tail.next()) else {
            return look("more than one record has no checkpoint");
        };
        if rec_text.lines().take(covered).any(|l| l == line) {
            return look("the record without a checkpoint is one that is covered already");
        }
        let bytes = record_of(line)?;
        let own = decode_record(&bytes).is_ok_and(|(payload, _)| {
            verify_event(&payload, &self.signer.pubkey_hex()).is_ok_and(|e| {
                encode_record(&payload, Some(e.fields.kind.as_str())).is_ok_and(|b| b == bytes)
            })
        });
        if !own {
            return look("the record without a checkpoint is not an event of this writer");
        }
        Ok(())
    }

    fn write_line(&self, file: &str, line: &str) -> Result<(), String> {
        // a file's first line makes the file's name new: its directory is synced too before the line is acknowledged
        let at = self.ledger_dir().join(file);
        let (mut f, was_empty) =
            entropa_ledger::durable::open_append(&at).map_err(|e| io(file, e))?;
        f.write_all(format!("{line}\n").as_bytes())
            .map_err(|e| io(file, e))?;
        entropa_ledger::durable::finish_append(&at, &f, was_empty).map_err(|e| match e {
            entropa_ledger::durable::AppendError::Io(e) => io(file, e),
            entropa_ledger::durable::AppendError::DirSync => {
                entropa_ledger::durable::DIR_SYNC_FAILED.to_string()
            }
        })
    }

    /// Make a ledger that a kill left with a record but no checkpoint verifiable again, WITHOUT appending anything: the record is set aside (see [`Self::set_aside`]). `Ok(true)` when it repaired.
    pub fn repair(&self) -> Result<bool, String> {
        let _lock = self.lock()?;
        let mut guard = self.cached_state();
        self.check_writable()?;
        let (st, repaired) = self.rebuild()?;
        *guard = Some(st);
        Ok(repaired)
    }

    /// Sign and append one event (record line, then checkpoint line). Returns the index of the record.
    pub fn append_event(&self, fields: &EventFields) -> Result<usize, String> {
        let _lock = self.lock()?;
        let mut guard = self.cached_state();
        self.check_writable()?;
        let now = self.files_now()?;
        // the cached state is taken out for the whole append and put back only after both lines are written: any early return
        // or panic on the way leaves no cache, and the next append rebuilds it from the files
        let mut st = match guard.take() {
            Some(s) if s.left == now && s.appends < FULL_CHECK_EVERY => s,
            _ => self.rebuild()?.0,
        };
        let signed =
            sign_event(&Dyn(self.signer.as_ref()), fields).map_err(|e| format!("{e:?}"))?;
        let payload = encode_event(&signed).map_err(|e| format!("{e:?}"))?;
        let record = encode_record(&payload, Some(fields.kind.as_str()))
            .map_err(|_| "record too large".to_string())?;
        // sign the new checkpoint BEFORE anything is written; a failure leaves the files untouched and the in-memory tree is dropped
        let index = st.tlog.append(&record);
        let cp = st
            .tlog
            .checkpoint_with(&Dyn(self.signer.as_ref()), fields.ts)
            .map_err(|e| e.to_string())?;
        let cp_line =
            serde_json::to_string(&cp).map_err(|_| "checkpoint not encodable".to_string())?;
        // checked BEFORE the record is written: a checkpoint the reader would refuse leaves the files untouched
        entropa_ledger::check_checkpoint_line(&cp_line).map_err(|e| format!("{e:?}"))?;
        self.write_line("records.log", &hex::encode(&record))?;
        match self.failpoint {
            Some(Failpoint::AfterRecord) => {
                return Err("failpoint: after the record line".into());
            }
            Some(Failpoint::AbortAfterRecord) => std::process::abort(),
            None => {}
        }
        self.write_line("checkpoints.log", &cp_line)?;
        // the event is recorded: files that cannot be looked at now only cost the next append a whole look
        if let Ok(left) = self.files_now() {
            st.left = left;
            st.appends += 1;
            *guard = Some(st);
        }
        Ok(index)
    }

    /// The cached state, locked. A lock poisoned by a panic in an earlier append is recovered with NO cache (the state it held
    /// may be half updated): the next append rebuilds it from the files.
    fn cached_state(&self) -> std::sync::MutexGuard<'_, Option<State>> {
        match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => {
                let mut g = poisoned.into_inner();
                *g = None;
                self.state.clear_poison();
                g
            }
        }
    }

    /// The number of records in the ledger on disk.
    pub fn len(&self) -> Result<usize, String> {
        let text = match std::fs::read_to_string(self.ledger_dir().join("records.log")) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(io("records.log", e)),
        };
        Ok(text.lines().count())
    }
    /// True when the ledger holds no record.
    pub fn is_empty(&self) -> Result<bool, String> {
        self.len().map(|n| n == 0)
    }
}
