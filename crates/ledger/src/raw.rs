//! INS2 slice 2b: read the ledger files RAW (records.log, checkpoints.log), without the store's own refusals, so a verifier can say WHICH way a ledger is wrong.
use crate::LedgerError;
use entropa_core::anchor::{AnyCheckpoint, CheckpointV2, CheckpointV3};
use entropa_core::merkle::{leaf_hash, Hash};
use entropa_core::transparency_log::Checkpoint;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The longest record line read (hex of a 64 KiB record, and the newline).
pub const MAX_RECORD_LINE: usize = 2 * 64 * 1024 + 2;
/// The longest checkpoint line read (a v2 checkpoint is about 11 KB).
pub const MAX_CHECKPOINT_LINE: usize = 32 * 1024;
const MAX_RECORD_BYTES: usize = 64 * 1024;

/// What the verifier needs from a ledger directory: one leaf hash per record and the checkpoints in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawLedger {
    /// Leaf hash of each record, in order.
    pub leaves: Vec<Hash>,
    /// Every checkpoint line, v1, v2 or v3.
    pub checkpoints: Vec<AnyCheckpoint>,
}

impl RawLedger {
    /// Whether exactly one whole record stands after the last checkpoint, and that checkpoint's root is the root of the records
    /// before it: what a writer leaves between its two writes, and one that was stopped there. No signature is checked here.
    pub fn last_record_waits(&self) -> bool {
        last_record_waits(&self.leaves, &self.checkpoints)
    }
}

fn last_record_waits(leaves: &[Hash], checkpoints: &[AnyCheckpoint]) -> bool {
    let Some((_, before)) = leaves.split_last() else {
        return false;
    };
    match checkpoints.last() {
        None => before.is_empty(),
        Some(cp) => {
            let root = match cp {
                AnyCheckpoint::V1(c) => c.root,
                AnyCheckpoint::V2(c) => c.root,
                AnyCheckpoint::V3(c) => c.root,
            };
            covered(cp) == before.len() && entropa_core::merkle::root(before) == Some(root)
        }
    }
}

fn corrupt(what: &str) -> LedgerError {
    LedgerError::Corrupt(what.to_string())
}

/// How long [`read_raw_live`] waits between two looks when nothing was added,
const LIVE_WAIT: Duration = Duration::from_millis(5);
/// giving up after this many looks in a row with nothing added (0.2 s),
const LIVE_IDLE_WAITS: u32 = 40;
/// or after this many looks in all, while lines go on arriving; a line that is half there then still gets its 0.2 s, within
/// [`SIGNING_LOOKS`].
const LIVE_LOOKS: u32 = 400;
/// Where all that is missing is the checkpoint of the last record, a writer may be waiting for a slow disk: this many looks with
/// nothing added (5 s),
const SIGNING_IDLE_WAITS: u32 = 1_000;
/// or this many in all.
const SIGNING_LOOKS: u32 = 1_400;

/// The lines of one ledger file, each read with a hard length limit. A missing file has no lines. The file stays open, so a later
/// [`Lines::read_more`] goes on where the last one stopped and hands out every line once.
struct Lines {
    path: PathBuf,
    max: usize,
    file: Option<BufReader<File>>,
    /// The start of a last line that has no newline yet.
    part: Vec<u8>,
}

impl Lines {
    fn new(path: PathBuf, max: usize) -> Lines {
        Lines {
            path,
            max,
            file: None,
            part: Vec::new(),
        }
    }

    /// Read what there is now; whether anything was there.
    fn read_more(
        &mut self,
        mut each: impl FnMut(&[u8]) -> Result<(), LedgerError>,
    ) -> Result<bool, LedgerError> {
        let unreadable = || LedgerError::Io("a ledger file cannot be read".into());
        let r = match &mut self.file {
            Some(r) => r,
            None => match File::open(&self.path) {
                Ok(f) => self.file.insert(BufReader::new(f)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(_) => return Err(unreadable()),
            },
        };
        let mut any = false;
        loop {
            let left = (self.max + 1).saturating_sub(self.part.len());
            let n = r
                .by_ref()
                .take(left as u64)
                .read_until(b'\n', &mut self.part)
                .map_err(|_| unreadable())?;
            if n == 0 {
                return Ok(any);
            }
            any = true;
            let ended = self.part.last() == Some(&b'\n');
            if ended {
                self.part.pop();
            }
            if self.part.len() > self.max {
                return Err(corrupt("a line is too long"));
            }
            if !ended {
                return Ok(any);
            }
            each(&self.part)?;
            self.part.clear();
        }
    }

    /// Whether the last line read so far has no newline.
    fn cut(&self) -> bool {
        !self.part.is_empty()
    }
}

/// True when any hex field of a checkpoint line holds an upper-case digit (the documented layout is lower case).
pub(crate) fn upper_case_hex_field(v: &serde_json::Value) -> bool {
    ["root", "prev", "signature", "proposer_pubkey", "log_id"]
        .iter()
        .filter_map(|k| v.get(*k).and_then(serde_json::Value::as_str))
        .any(|t| t.bytes().any(|b| b.is_ascii_uppercase()))
}

const V1_KEYS: [&str; 5] = ["root", "size", "timestamp", "proposer_pubkey", "signature"];
const V2_KEYS: [&str; 7] = [
    "root",
    "size",
    "timestamp",
    "proposer_pubkey",
    "signature",
    "counter",
    "prev",
];
const V3_KEYS: [&str; 9] = [
    "root",
    "size",
    "timestamp",
    "proposer_pubkey",
    "signature",
    "counter",
    "prev",
    "log_id",
    "role",
];
/// Largest whole number that survives a round trip through JSON numbers everywhere (the bound the anchor decoder uses).
const MAX_SAFE_INT: u64 = (1 << 53) - 1;

/// One checkpoint line: strict JSON (a repeated key is refused), a CLOSED key set per version (a line with a `log_id` is v3, one with a `counter` is v2; v1: root, size, timestamp, proposer_pubkey, signature; v2 adds counter and prev; v3 adds log_id and role, a role of the shape `role_ok` accepts),
/// whole numbers not above 2^53 - 1, lower-case hex, and the very bytes this program writes for these values (no other spacing, field
/// order or escapes, and no carriage return). Any other line is `Corrupt` with a fixed text that never echoes it.
pub(crate) fn parse_checkpoint_text(text: &str) -> Result<AnyCheckpoint, LedgerError> {
    let v = entropa_witness::strict_json::from_str(text)
        .map_err(|_| corrupt("a checkpoint line is not valid"))?;
    let cp = checkpoint_value(v)?;
    let written = match &cp {
        AnyCheckpoint::V1(c) => serde_json::to_string(c),
        AnyCheckpoint::V2(c) => serde_json::to_string(c),
        AnyCheckpoint::V3(c) => serde_json::to_string(c),
    };
    if written.ok().as_deref() != Some(text) {
        return Err(corrupt(
            "a checkpoint line is not in the form this program writes (spacing, field order or line ends were changed)",
        ));
    }
    Ok(cp)
}

/// One checkpoint in its own version given as a JSON value (a version 2 bundle's checkpoints and head): the rules of a checkpoint
/// line. `None` for anything else.
pub(crate) fn checkpoint_any_value(v: &serde_json::Value) -> Option<AnyCheckpoint> {
    checkpoint_value(v.clone()).ok()
}

fn checkpoint_value(v: serde_json::Value) -> Result<AnyCheckpoint, LedgerError> {
    let Some(obj) = v.as_object() else {
        return Err(corrupt("a checkpoint line is not valid"));
    };
    // the version is read from the closed key set: a line with a log id is v3, one with a counter is v2
    let v3 = obj.contains_key("log_id");
    let v2 = !v3 && obj.contains_key("counter");
    let want: &[&str] = if v3 {
        &V3_KEYS
    } else if v2 {
        &V2_KEYS
    } else {
        &V1_KEYS
    };
    if obj.len() != want.len() || !want.iter().all(|k| obj.contains_key(*k)) {
        return Err(corrupt(
            "a checkpoint line has unexpected or missing fields",
        ));
    }
    for k in ["size", "timestamp", "counter"] {
        if let Some(n) = obj.get(k) {
            if !n.as_u64().is_some_and(|x| x <= MAX_SAFE_INT) {
                return Err(corrupt(
                    "a checkpoint number is not a whole number in range",
                ));
            }
        }
    }
    if upper_case_hex_field(&v) {
        return Err(corrupt("a checkpoint hex field is not lower-case"));
    }
    if v3 {
        let cp = serde_json::from_value::<CheckpointV3>(v)
            .map_err(|_| corrupt("a checkpoint line is not valid"))?;
        if !entropa_core::anchor::role_ok(&cp.role) {
            return Err(corrupt("a checkpoint line is not valid"));
        }
        Ok(AnyCheckpoint::V3(cp))
    } else if v2 {
        serde_json::from_value::<CheckpointV2>(v)
            .map(AnyCheckpoint::V2)
            .map_err(|_| corrupt("a checkpoint line is not valid"))
    } else {
        serde_json::from_value::<Checkpoint>(v)
            .map(AnyCheckpoint::V1)
            .map_err(|_| corrupt("a checkpoint line is not valid"))
    }
}

/// One v1 checkpoint given as a JSON value (a bundle's checkpoints and head): the same closed key set, number bound and
/// lower-case hex as a v1 checkpoint line. `None` for anything else.
pub(crate) fn checkpoint_v1_value(v: &serde_json::Value) -> Option<Checkpoint> {
    let obj = v.as_object()?;
    if obj.len() != V1_KEYS.len() || !V1_KEYS.iter().all(|k| obj.contains_key(*k)) {
        return None;
    }
    for k in ["size", "timestamp"] {
        if !obj[k].as_u64().is_some_and(|x| x <= MAX_SAFE_INT) {
            return None;
        }
    }
    if upper_case_hex_field(v) {
        return None;
    }
    serde_json::from_value::<Checkpoint>(v.clone()).ok()
}

fn parse_checkpoint(line: &[u8]) -> Result<AnyCheckpoint, LedgerError> {
    let text = std::str::from_utf8(line).map_err(|_| corrupt("a checkpoint line is not text"))?;
    parse_checkpoint_text(text)
}

/// Would the reader accept `line` as a line of `checkpoints.log`? Every writer calls this BEFORE it writes the line, so nothing is
/// ever written that would later make the ledger unreadable (for example a time above 2^53 - 1).
pub fn check_checkpoint_line(line: &str) -> Result<(), LedgerError> {
    if line.len() > MAX_CHECKPOINT_LINE || line.contains('\n') {
        return Err(LedgerError::Invalid(
            "the checkpoint line would not be readable (too long or not one line)".into(),
        ));
    }
    parse_checkpoint_text(line).map(|_| ()).map_err(|_| {
        LedgerError::Invalid(
            "the checkpoint would not be readable (a number out of range or a malformed field)"
                .into(),
        )
    })
}

/// Read `dir/records.log` and `dir/checkpoints.log`. A missing file is empty. Any malformed content is `LedgerError::Corrupt` with a fixed text.
pub fn read_raw(dir: &Path) -> Result<RawLedger, LedgerError> {
    read_raw_with(dir, &mut |_| {})
}

/// Like [`read_raw`], and hands every record's bytes to `on_record` as it is read (so a caller can check each record without keeping them all).
pub fn read_raw_with(
    dir: &Path,
    on_record: &mut dyn FnMut(&[u8]),
) -> Result<RawLedger, LedgerError> {
    read(dir, on_record, false)
}

/// Like [`read_raw_with`], for a ledger that a writer may be appending to. A record is written before the checkpoint over it, so a
/// reader can meet a line that is not finished, or one file ahead of the other. While that is so, this reader goes ON reading where it
/// stopped in both files, until they meet or a short time has passed (40 looks 5 ms apart with nothing added, 400 looks in all; 1,000 and
/// 1,400 while only the last record's checkpoint is missing, see [`RawLedger::last_record_waits`]; 40 and 1,400 while a line is
/// half there, counted from its last bytes). It reads no line
/// twice (each record goes to `on_record` once), leaves out nothing it has read, and decides nothing: a fault that stays is in the
/// result, or is the same error, as with `read_raw_with`.
pub fn read_raw_live(
    dir: &Path,
    on_record: &mut dyn FnMut(&[u8]),
) -> Result<RawLedger, LedgerError> {
    read(dir, on_record, true)
}

/// How many records a checkpoint covers.
fn covered(cp: &AnyCheckpoint) -> usize {
    match cp {
        AnyCheckpoint::V1(c) => c.size,
        AnyCheckpoint::V2(c) => c.size,
        AnyCheckpoint::V3(c) => c.size,
    }
}

fn read(
    dir: &Path,
    on_record: &mut dyn FnMut(&[u8]),
    live: bool,
) -> Result<RawLedger, LedgerError> {
    let mut leaves = Vec::new();
    let mut checkpoints: Vec<AnyCheckpoint> = Vec::new();
    let mut records = Lines::new(dir.join("records.log"), MAX_RECORD_LINE);
    let mut signed = Lines::new(dir.join("checkpoints.log"), MAX_CHECKPOINT_LINE);
    let mut idle = 0;
    let mut looks = 0;
    // whether only the last checkpoint is missing, once it was asked and nothing came since
    let mut waits = None;
    loop {
        looks += 1;
        let mut added = records.read_more(|l| {
            let text = std::str::from_utf8(l).map_err(|_| corrupt("a record line is not hex"))?;
            if text.bytes().any(|b| b.is_ascii_uppercase()) {
                return Err(corrupt("a record line is not lower-case hex"));
            }
            let bytes = hex::decode(text).map_err(|_| corrupt("a record line is not hex"))?;
            if bytes.is_empty() || bytes.len() > MAX_RECORD_BYTES {
                return Err(corrupt("a stored record is empty or too large"));
            }
            leaves.push(leaf_hash(&bytes));
            on_record(&bytes);
            Ok(())
        })?;
        if !records.cut() {
            added |= signed.read_more(|l| {
                checkpoints.push(parse_checkpoint(l)?);
                Ok(())
            })?;
        }
        let cut = records.cut() || signed.cut();
        let level = checkpoints.last().map_or(0, covered) == leaves.len();
        if added {
            // what came in this look counts before it is asked whether the time is over
            idle = 0;
            waits = None;
        }
        let mut over = looks >= LIVE_LOOKS || idle >= LIVE_IDLE_WAITS;
        if live && over && looks < SIGNING_LOOKS {
            over = if cut {
                // a line that began to arrive gets its short time, however late it began
                idle >= LIVE_IDLE_WAITS
            } else {
                idle >= SIGNING_IDLE_WAITS
                    || !*waits.get_or_insert_with(|| last_record_waits(&leaves, &checkpoints))
            };
        }
        if !live || (level && !cut) || over {
            if cut {
                return Err(corrupt("file ends with a partial line"));
            }
            break;
        }
        if !added {
            idle += 1;
            std::thread::sleep(LIVE_WAIT);
        }
    }
    // every v3 line must name the ledger in the header (and a header that is present must be valid)
    let header = crate::header::read_header(dir)?;
    crate::header::check_header(header.as_ref(), &checkpoints)?;
    Ok(RawLedger {
        leaves,
        checkpoints,
    })
}
