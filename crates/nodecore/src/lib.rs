//! NODECORE (a stage record (not published)): the ONE network-free implementation of "validate a request, sign it, append it with a signed checkpoint" and "re-read a ledger and check
//! every signature". The request parser is strict: a duplicated key is refused in every schema (decision D1, the reviewer 2026-11-16). No network, no KMS, no clock except the default `ts`.
pub mod node_files;
pub mod opts;
pub mod owner;
mod version_2;
pub use version_2::{
    append_decision, append_decision_waiting, checked, decision_v2, header_is_there, knows,
    names_in_force, owner_rules, LedgerV2, NAMES_FIRST, SWITCH_STOPPED,
};

use entropa_core::anchor::{sign_v2, AnyCheckpoint, CheckpointV2};
use entropa_core::merkle::{leaf_hash, root as merkle_root, Hash};
use entropa_core::transparency_log::{decode_record, encode_record, sign_checkpoint};
use entropa_core::{CheckpointSigner, SignError};
use entropa_ledger::{
    council_fields, decode_any, encode_event, evidence_fields, is_version_2, platinum_fields,
    sign_event, too_many_uncovered, verify_any, AgentMeta, ControlCode, CouncilStep, Decision,
    EventFields, EvidenceRecord, FileStore, Handle, Kind, LabelCode, LedgerError, LedgerKind,
    LedgerStore, OwnerRules, PlatinumDecision, Provider, ReadBefore, ReasonCode, WarmWriter,
    HELD_ELSEWHERE, HOLDS_VERSION_2, OTHER_KEY_ID,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

/// Every FULL_CHECK_EVERY-th append of a process re-reads and re-checks the whole ledger, like the first; the ones between
/// append to a [`WarmWriter`] when the files are exactly as this process left them.
pub const FULL_CHECK_EVERY: u32 = 1000;

/// The warm writer of each ledger this process appended to, and how many appends it made since the last full check.
struct Warm {
    w: WarmWriter,
    /// The key it signs with: the last checkpoint it knows is its own, and one it wrote itself or found signed with this key.
    pubkey: String,
    /// Whether the full open before it, and every append since, was given the kinds this ledger holds.
    kind_seen: bool,
    since_full: u32,
}

static WARM: Mutex<BTreeMap<PathBuf, Warm>> = Mutex::new(BTreeMap::new());

fn warm_map() -> MutexGuard<'static, BTreeMap<PathBuf, Warm>> {
    WARM.lock().unwrap_or_else(|p| p.into_inner())
}

/// Why a node operation failed. `Display` is the bare message (no prefix): the callers add their own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeError {
    /// The request is not acceptable (closed list, shape, size).
    Invalid(String),
    /// A file or signer failed.
    Io(String),
    /// A ledger failed verification.
    Verify(String),
    /// The store itself refused, at the named stage; the text is the store's own.
    Store(StoreStage, String),
}

/// Where in an append the store refused (the gate words each stage differently).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreStage {
    /// Opening the ledger directory.
    Open,
    /// Writing the record line.
    Append,
    /// Writing the checkpoint line.
    Checkpoint,
}
impl std::fmt::Display for NodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NodeError::Invalid(m)
            | NodeError::Io(m)
            | NodeError::Verify(m)
            | NodeError::Store(_, m) => f.write_str(m),
        }
    }
}
impl std::error::Error for NodeError {}

/// What an append returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// Position in the ledger.
    pub index: u64,
    /// Hash of the subject (never the text).
    pub subject_hash: String,
    /// Ledger size after the append.
    pub size: u64,
    /// Merkle root after the append (hex).
    pub root: String,
    /// What opening the ledger repaired first (a last line cut off by a crash or a full disk), one line each; usually empty.
    pub repairs: Vec<String>,
    /// What the append set aside before writing, one line each: records a crashed writer wrote but no checkpoint covers
    /// (never acknowledged). Empty almost always.
    pub set_aside: Vec<String>,
}

/// The refusal a v1 or v2 writer gives on a ledger whose last checkpoint is v3.
fn after_v3() -> NodeError {
    NodeError::Store(
        StoreStage::Checkpoint,
        "the ledger has v3 checkpoints; a v2 checkpoint cannot follow them".into(),
    )
}

/// How many records of the store its last checkpoint covers. A single one after them was never acknowledged, and the next append sets
/// it aside; with more than one the append is refused.
pub fn covered_records(store: &FileStore) -> usize {
    match store.any_checkpoints().last() {
        Some(AnyCheckpoint::V1(c)) => c.size,
        Some(AnyCheckpoint::V2(c)) => c.size,
        Some(AnyCheckpoint::V3(c)) => c.size,
        None => 0,
    }
}

/// Set aside the records no checkpoint covers (a writer died between a record line and its checkpoint), so the store again
/// holds only acknowledged, checkpointed records before this append is written.
///
/// A writer puts a checkpoint after each record, so a stop leaves one such record at most. More of them mean that checkpoints were
/// lost or that another program wrote here, and an acknowledged record could be among them: refused, and nothing is changed.
fn set_aside_uncovered(store: &mut FileStore) -> Result<Vec<String>, NodeError> {
    let covered = may_set_aside(store)?;
    store
        .set_aside_records_after(covered)
        .map(|line| line.into_iter().collect())
        .map_err(|e| NodeError::Store(StoreStage::Open, format!("{e:?}")))
}

/// How many records stay when [`set_aside_uncovered`] has done its work, or why it will not; nothing is changed.
fn may_set_aside(store: &FileStore) -> Result<usize, NodeError> {
    let (records, covered) = (store.len(), covered_records(store));
    if records > covered + 1 {
        return Err(NodeError::Verify(too_many_uncovered(
            &store.name(),
            records,
            covered,
        )));
    }
    if records > covered && store.cut_record_moved() {
        return Err(NodeError::Verify(format!(
            "a cut last line of {}/records.log was moved aside when it was opened, and a whole record without a checkpoint stands \
             before it; a stopped writer leaves one of the two at most, so that record was not dropped: a person must look \
             (docs/RUNBOOK-FAILURES.md, \"More than one record without a checkpoint\")",
            store.name()
        )));
    }
    Ok(covered)
}

/// A borrowed signer behind a trait object, usable where a sized signer is expected.
struct Dyn<'a>(&'a dyn CheckpointSigner);
impl CheckpointSigner for Dyn<'_> {
    fn algorithm(&self) -> &'static str {
        self.0.algorithm()
    }
    fn pubkey_hex(&self) -> String {
        self.0.pubkey_hex()
    }
    fn try_sign_hex(&self, msg: &[u8]) -> Result<String, SignError> {
        #[cfg(feature = "faults")]
        fault_at_a_signature()?;
        self.0.try_sign_hex(msg)
    }
}

/// Whether the fault points of the crash tests are built in: for the tests of the programs. No release build holds them.
#[doc(hidden)]
pub const FAULTS_BUILT_IN: bool = cfg!(feature = "faults");

/// Tests only: `ENTROPA_FAULT=sign-fails@<n>` lets the n-th signature of the process fail, as a key in a cloud does that gives no
/// answer; `sign-waits@<n>` lets it wait first, for `ENTROPA_FAULT_WAIT_MS` milliseconds (3000 when that is not set).
#[cfg(feature = "faults")]
fn fault_at_a_signature() -> Result<(), SignError> {
    if entropa_ledger::faults::hit("sign-fails") {
        return Err(SignError::Backend("no answer (a test's fault)".into()));
    }
    if entropa_ledger::faults::hit("sign-waits") {
        let ms = std::env::var("ENTROPA_FAULT_WAIT_MS").ok();
        let ms = ms.and_then(|v| v.parse().ok()).unwrap_or(3000);
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
    Ok(())
}

/// Crash tests only (the `faults` feature): `ENTROPA_FAULT=<point>@<n>` arms the ledger's fault point once per process.
#[cfg(feature = "faults")]
fn arm_faults() {
    static DONE: std::sync::Once = std::sync::Once::new();
    DONE.call_once(|| {
        let armed = std::env::var("ENTROPA_FAULT").ok().and_then(|v| {
            let (p, n) = v.split_once('@')?;
            Some((p.to_string(), n.parse::<u32>().ok()?))
        });
        if let Some((p, n)) = armed {
            entropa_ledger::faults::arm(&p, n);
        }
    });
}
fn invalid<T>(m: impl Into<String>) -> Result<T, NodeError> {
    Err(NodeError::Invalid(m.into()))
}
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str, NodeError> {
    v[k].as_str()
        .ok_or_else(|| NodeError::Invalid(format!("{k}: required text")))
}
/// A whole number the ledger can read back (0 to 2^53 - 1).
fn num(v: &Value, k: &str) -> Result<u64, NodeError> {
    v[k].as_u64()
        .filter(|n| *n <= MAX_TS)
        .ok_or_else(|| NodeError::Invalid(format!("{k}: required whole number")))
}
/// A short token the ledger can read back: 1 to 64 of letters, digits and `. _ : / -`.
fn short_token<'a>(v: &'a Value, k: &str) -> Result<&'a str, NodeError> {
    let t = text(v, k)?;
    let ok = (1..=64).contains(&t.len())
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'));
    if ok {
        Ok(t)
    } else {
        invalid(format!("{k}: must be 1 to 64 letters, digits or . _ : / -"))
    }
}
fn closed<T>(x: Option<T>, k: &str) -> Result<T, NodeError> {
    x.ok_or_else(|| NodeError::Invalid(format!("{k}: not in the closed list")))
}

/// Parse a request strictly (duplicated keys refused), check it is an object whose keys are all in `allowed` (or `ts`).
fn parse(request: &str, allowed: &[&str]) -> Result<Value, NodeError> {
    let v = entropa_witness::strict_json::from_str(request)
        .map_err(|_| NodeError::Invalid("request is not JSON (or has a duplicated key)".into()))?;
    let obj = v
        .as_object()
        .ok_or_else(|| NodeError::Invalid("request must be an object".into()))?;
    // the caller's own text never comes back in a refusal
    if obj
        .keys()
        .any(|k| !allowed.contains(&k.as_str()) && k.as_str() != "ts")
    {
        return invalid("unknown field");
    }
    Ok(v)
}
fn model(v: &Value) -> Result<AgentMeta, NodeError> {
    Ok(AgentMeta {
        provider: closed(Provider::parse(text(v, "provider")?), "provider")?,
        model_id: short_token(v, "model_id")?.to_string(),
        input_tokens: num(v, "input_tokens")?,
        output_tokens: num(v, "output_tokens")?,
        cost_micro_usd: num(v, "cost_micro_usd")?,
    })
}
/// The largest time, count or cost a ledger can read back (its numbers are whole numbers up to 2^53 - 1).
const MAX_TS: u64 = (1 << 53) - 1;
/// The time the caller states (recorded as given: the ledger orders by index, not by time), or now when there is none. A time
/// that is not a whole number, or that the ledger could not read back, is refused here, before anything is signed or written.
fn ts(v: &Value) -> Result<u64, NodeError> {
    // absent: now. Given: it must be a whole number (text, a fraction, a negative, null and the rest are refused, never replaced)
    let t = match v.get("ts") {
        None => now(),
        Some(x) => x
            .as_u64()
            .ok_or_else(|| NodeError::Invalid("ts: required whole number".into()))?,
    };
    if t > MAX_TS {
        return invalid("ts: above the largest time the ledger can hold");
    }
    Ok(t)
}

const DECISION_FIELDS: [&str; 11] = [
    "label",
    "decision",
    "reason",
    "input",
    "output",
    "run_id",
    "provider",
    "model_id",
    "input_tokens",
    "output_tokens",
    "cost_micro_usd",
];
const EVIDENCE_FIELDS: [&str; 10] = [
    "kind", "label", "decision", "reason", "control", "total", "passed", "flagged", "detail",
    "run_id",
];
const COUNCIL_FIELDS: [&str; 11] = [
    "label",
    "actor",
    "decision",
    "reason",
    "subject",
    "session_id",
    "provider",
    "model_id",
    "input_tokens",
    "output_tokens",
    "cost_micro_usd",
];

/// Validate one AI-decision request (strict JSON, duplicate keys refused) into event fields; `ts` defaults to now.
pub fn decision_fields(request: &str, pubkey_hex: &str) -> Result<EventFields, NodeError> {
    let v = parse(request, &DECISION_FIELDS)?;
    let d = PlatinumDecision {
        label: closed(LabelCode::parse(text(&v, "label")?), "label")?,
        decision: closed(Decision::parse(text(&v, "decision")?), "decision")?,
        reason: closed(ReasonCode::parse(text(&v, "reason")?), "reason")?,
        input: text(&v, "input")?,
        output: text(&v, "output")?,
        run_id: text(&v, "run_id")?,
        model: model(&v)?,
        ts: ts(&v)?,
        key_id: entropa_approvals::key_id(pubkey_hex),
    };
    platinum_fields(&d).map_err(|e| NodeError::Invalid(format!("{e:?}")))
}
/// Validate one evidence request into event fields.
pub fn evidence_event(request: &str, pubkey_hex: &str) -> Result<EventFields, NodeError> {
    let v = parse(request, &EVIDENCE_FIELDS)?;
    let rec = EvidenceRecord {
        kind: closed(Kind::parse(text(&v, "kind")?), "kind")?,
        label: closed(LabelCode::parse(text(&v, "label")?), "label")?,
        decision: closed(Decision::parse(text(&v, "decision")?), "decision")?,
        reason: closed(ReasonCode::parse(text(&v, "reason")?), "reason")?,
        control: closed(ControlCode::parse(text(&v, "control")?), "control")?,
        total: num(&v, "total")?,
        passed: num(&v, "passed")?,
        flagged: num(&v, "flagged")?,
        detail: text(&v, "detail")?,
        run_id: text(&v, "run_id")?,
        ts: ts(&v)?,
        key_id: entropa_approvals::key_id(pubkey_hex),
    };
    evidence_fields(&rec).map_err(|e| NodeError::Invalid(format!("{e:?}")))
}
/// Validate one council request into event fields. Model fields are optional, but all five come together.
pub fn council_event(request: &str, pubkey_hex: &str) -> Result<EventFields, NodeError> {
    let v = parse(request, &COUNCIL_FIELDS)?;
    let obj = v
        .as_object()
        .ok_or_else(|| NodeError::Invalid("request must be an object".into()))?;
    let keys = [
        "provider",
        "model_id",
        "input_tokens",
        "output_tokens",
        "cost_micro_usd",
    ];
    let model = match keys.iter().filter(|k| obj.contains_key(**k)).count() {
        0 => None,
        5 => Some(model(&v)?),
        _ => return invalid("model fields come together: provider, model_id, tokens and cost"),
    };
    let step = CouncilStep {
        label: closed(LabelCode::parse(text(&v, "label")?), "label")?,
        actor: closed(Handle::parse(text(&v, "actor")?), "actor")?,
        decision: closed(Decision::parse(text(&v, "decision")?), "decision")?,
        reason: closed(ReasonCode::parse(text(&v, "reason")?), "reason")?,
        subject: text(&v, "subject")?,
        session_id: text(&v, "session_id")?,
        model,
        ts: ts(&v)?,
        key_id: entropa_approvals::key_id(pubkey_hex),
    };
    council_fields(&step).map_err(|e| NodeError::Invalid(format!("{e:?}")))
}

/// The writer for one append: the warm one when its files are as this process left them and the full check is not due, else a full
/// open (which repairs a cut last line and sets aside records no checkpoint covers, both said in the receipt).
fn writer_for(
    key: &Path,
    cached: Option<Warm>,
    pubkey_hex: &str,
    accept: Option<fn(Kind) -> bool>,
) -> Result<(Warm, Vec<String>, Vec<String>), NodeError> {
    if let Some(mut c) = cached {
        // the last checkpoint is not looked at again: its line is compared with what this writer left, and that one is of its key
        if c.since_full + 1 < FULL_CHECK_EVERY
            && c.pubkey == pubkey_hex
            && (c.kind_seen || accept.is_none())
            && c.w.owner_rules().is_none()
            && c.w.resume().map_err(not_opened)?
        {
            c.since_full += 1;
            // what this append writes was not asked for its kind, so the next one that asks opens in full
            c.kind_seen &= accept.is_some();
            return Ok((c, Vec::new(), Vec::new()));
        }
    }
    let mut store = FileStore::open_to_append_as(key, pubkey_hex).map_err(not_opened)?;
    if let Some(accept) = accept {
        last_record_is_of(&store, accept)?;
    }
    // a warm writer kept from here on is for a ledger of version 1: a later switch changes the header, and its files are read again
    version_1_only(&store)?;
    let set_aside = set_aside_uncovered(&mut store)?;
    let repairs = store.repairs().to_vec();
    let w = store
        .into_warm()
        .map_err(|e| NodeError::Store(StoreStage::Open, format!("{e:?}")))?;
    let pubkey = pubkey_hex.to_string();
    let since_full = 0;
    Ok((
        Warm {
            w,
            pubkey,
            kind_seen: accept.is_some(),
            since_full,
        },
        repairs,
        set_aside,
    ))
}

/// Why a ledger did not open for a writer: with `Verify` a person has to look (more than one record without a checkpoint, a last
/// checkpoint of another key, a ledger closed to version 1 records).
fn not_opened(e: LedgerError) -> NodeError {
    match e {
        LedgerError::Verify(m) => NodeError::Verify(m),
        e => NodeError::Store(StoreStage::Open, format!("{e:?}")),
    }
}

fn holds_version_2(store: &FileStore) -> Result<bool, NodeError> {
    store
        .holds_version_2()
        .map_err(|e| NodeError::Store(StoreStage::Open, format!("{e:?}")))
}

/// A ledger goes from version 1 to version 2 and never back: a version 1 record after a version 2 record would make every later
/// verification fail. Every append of a version 1 record asks this.
fn version_1_only(store: &FileStore) -> Result<(), NodeError> {
    if holds_version_2(store)? {
        return Err(NodeError::Verify(HOLDS_VERSION_2.into()));
    }
    Ok(())
}

/// A version 2 record is written by [`LedgerV2::append`] and in no other way: only that asks the rules over the whole ledger.
fn no_version_2(record: &[u8]) -> Result<(), NodeError> {
    if is_version_2(record) {
        return Err(NodeError::Invalid(
            "a version 2 record is appended only by the writer that asks its ledger's rules".into(),
        ));
    }
    Ok(())
}

/// Refuses a ledger whose last record under a checkpoint is not an event of a kind `accept` takes: the folder may hold the files of
/// another ledger, which the same key may have signed. A ledger without a checkpoint is taken. Only that one record is looked at; a
/// verify looks at all of them.
pub fn last_record_is_of(store: &FileStore, accept: fn(Kind) -> bool) -> Result<(), NodeError> {
    let Some(last) = covered_records(store).checked_sub(1) else {
        return Ok(());
    };
    let kind = store
        .record(last)
        .and_then(|r| decode_record(&r).ok())
        .and_then(|(payload, _)| decode_any(&payload).ok());
    if kind.as_ref().is_some_and(|ev| ev.fits(accept)) {
        return Ok(());
    }
    let what = kind.map_or("no event that can be read", |ev| ev.kind());
    Err(NodeError::Verify(format!(
        "the last record in the folder ({what}) is not a record of this ledger, so nothing was written: the files may be those of another \
         ledger (docs/RUNBOOK-FAILURES.md, \"Another ledger's files in the folder\")"
    )))
}

/// Append `record` to the ledger at `key` with the checkpoint `make` signs for (root, size, previous checkpoint); the writer is
/// kept for the next append only when everything succeeded.
fn append_record(
    key: &Path,
    record: &[u8],
    subject_hash: &str,
    pubkey_hex: &str,
    accept: Option<fn(Kind) -> bool>,
    make: impl FnOnce(&WarmWriter, Hash, usize) -> Result<AnyCheckpoint, NodeError>,
) -> Result<Receipt, NodeError> {
    let mut map = warm_map();
    let cached = map.remove(key);
    no_version_2(record)?;
    let (mut warm, repairs, set_aside) = writer_for(key, cached, pubkey_hex, accept)?;
    let result = (|| {
        let root = warm.w.root_with(record);
        let size = warm.w.len() + 1;
        let cp = make(&warm.w, root, size)?;
        let index = warm
            .w
            .append(record)
            .map_err(|e| NodeError::Store(StoreStage::Append, format!("{e:?}")))?;
        #[cfg(feature = "faults")]
        if matches!(cp, AnyCheckpoint::V1(_)) {
            entropa_ledger::faults::abort_at("after-record");
        }
        match &cp {
            AnyCheckpoint::V1(c) => warm.w.put_checkpoint(c),
            AnyCheckpoint::V2(c) => warm.w.put_checkpoint_v2(c),
            // no writer of this version makes a v3 checkpoint
            AnyCheckpoint::V3(_) => Err(LedgerError::Invalid(
                "a v3 checkpoint is not written by this version".into(),
            )),
        }
        .map_err(|e| NodeError::Store(StoreStage::Checkpoint, format!("{e:?}")))?;
        #[cfg(feature = "faults")]
        if matches!(cp, AnyCheckpoint::V1(_)) {
            entropa_ledger::faults::abort_at("after-checkpoint");
        }
        let (size, root) = match &cp {
            AnyCheckpoint::V1(c) => (c.size, c.root),
            AnyCheckpoint::V2(c) => (c.size, c.root),
            AnyCheckpoint::V3(c) => (c.size, c.root),
        };
        Ok(Receipt {
            index: index as u64,
            subject_hash: subject_hash.to_string(),
            size: size as u64,
            root: hex::encode(root),
            repairs,
            set_aside,
        })
    })();
    warm.w.release();
    if result.is_ok() {
        map.insert(key.to_path_buf(), warm);
    }
    result
}

/// What an append met that passes when another program goes on. Nothing is written then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Met {
    /// The ledger's lock is held by another program.
    HeldLock,
    /// The change to version 2 is begun and not finished: another program is at it, or it was stopped.
    BegunChange,
}

/// Whether an append that met one of [`Met`] is tried again. It is asked each time, and waits itself before it says yes. [`Waits::never`]
/// is what a command does: the first held lock ends the append.
pub struct Waits<'a>(Option<&'a mut dyn FnMut(Met) -> bool>);

impl<'a> Waits<'a> {
    /// No waiting: the first held lock ends the append.
    pub fn never() -> Self {
        Waits(None)
    }
    /// Asks again as long as `says_yes` does.
    pub fn while_it(says_yes: &'a mut dyn FnMut(Met) -> bool) -> Self {
        Waits(Some(says_yes))
    }
    fn again(&mut self, met: Met) -> bool {
        self.0.as_mut().is_some_and(|ask| ask(met))
    }
    /// Asks `append` again while it meets something that passes.
    fn append(
        &mut self,
        mut append: impl FnMut() -> Result<Receipt, NodeError>,
    ) -> Result<Receipt, NodeError> {
        loop {
            match append() {
                Err(e) if met(&e).is_some_and(|m| self.again(m)) => {}
                r => return r,
            }
        }
    }
    /// Comes back when nobody holds the lock of the ledger at `key`, so that no signature is asked for while somebody does.
    fn until_free(&mut self, key: &Path) -> Result<(), NodeError> {
        while self.0.is_some() && FileStore::held_elsewhere(key) {
            if !self.again(Met::HeldLock) {
                return Err(not_opened(LedgerError::Io(HELD_ELSEWHERE.into())));
            }
        }
        Ok(())
    }
}

fn met(e: &NodeError) -> Option<Met> {
    match e {
        NodeError::Store(StoreStage::Open, m) if m.contains(HELD_ELSEWHERE) => Some(Met::HeldLock),
        NodeError::Verify(m) if m == SWITCH_STOPPED => Some(Met::BegunChange),
        _ => None,
    }
}

/// [`append_of`] for a caller that waits for the ledger's lock: `make` says the event. It is made once to see whether it is refused, and
/// again when the lock was free, so that its time is not the time before the wait; then it is signed, once. When the lock is taken by
/// another program meanwhile, the signed event is kept.
pub fn append_of_waiting(
    dir: &Path,
    sub: &str,
    signer: &dyn CheckpointSigner,
    make: &dyn Fn() -> Result<EventFields, NodeError>,
    accept: fn(Kind) -> bool,
    waits: &mut Waits<'_>,
) -> Result<Receipt, NodeError> {
    make()?;
    waits.until_free(&dir.join(sub))?;
    append_v1(dir, sub, signer, &make()?, Some(accept), waits)
}

/// Sign the event, append it to the ledger `dir/sub` with a signed checkpoint (signed BEFORE anything is written).
pub fn append(
    dir: &Path,
    sub: &str,
    signer: &dyn CheckpointSigner,
    fields: &EventFields,
) -> Result<Receipt, NodeError> {
    append_v1(dir, sub, signer, fields, None, &mut Waits::never())
}

/// [`append`] to a ledger that holds the kinds `accept` takes and no others (see [`last_record_is_of`]).
pub fn append_of(
    dir: &Path,
    sub: &str,
    signer: &dyn CheckpointSigner,
    fields: &EventFields,
    accept: fn(Kind) -> bool,
) -> Result<Receipt, NodeError> {
    append_v1(dir, sub, signer, fields, Some(accept), &mut Waits::never())
}

fn append_v1(
    dir: &Path,
    sub: &str,
    signer: &dyn CheckpointSigner,
    fields: &EventFields,
    accept: Option<fn(Kind) -> bool>,
    waits: &mut Waits<'_>,
) -> Result<Receipt, NodeError> {
    #[cfg(feature = "faults")]
    arm_faults();
    let label = fields.kind.as_str();
    let payload = encode_event(
        &sign_event(&Dyn(signer), fields).map_err(|e| NodeError::Io(format!("{e:?}")))?,
    )
    .map_err(|e| NodeError::Io(format!("{e:?}")))?;
    let record = encode_record(&payload, Some(label))
        .map_err(|_| NodeError::Invalid("record too large".into()))?;
    let (key, pubkey) = (dir.join(sub), signer.pubkey_hex());
    waits.append(|| {
        append_record(
            &key,
            &record,
            &fields.subject_hash,
            &pubkey,
            accept,
            |w, root, size| {
                // a v1 checkpoint may not follow a v2 one (a downgrade): refuse BEFORE the record is written, so no record is left without its checkpoint
                if matches!(
                    w.last_checkpoint(),
                    Some(AnyCheckpoint::V2(_) | AnyCheckpoint::V3(_))
                ) {
                    return Err(NodeError::Store(
                        StoreStage::Checkpoint,
                        "a v1 checkpoint cannot follow a v2 or v3 checkpoint".into(),
                    ));
                }
                sign_checkpoint(&Dyn(signer), &root, size, fields.ts)
                    .map(AnyCheckpoint::V1)
                    .map_err(|e| NodeError::Io(e.to_string()))
            },
        )
    })
}

/// Like [`append`], but the checkpoint is a v2 checkpoint: a counter that moves by one at every checkpoint (also at the same size), the chain digest of the previous v2 checkpoint
/// (zero for the first, which may follow v1 checkpoints), and a signature over the domain-tagged digest. The checkpoint time is the later of the event time and the previous
/// checkpoint's time, so an honest writer never emits a time that goes backwards.
pub fn append_v2(
    dir: &Path,
    sub: &str,
    signer: &dyn CheckpointSigner,
    fields: &EventFields,
) -> Result<Receipt, NodeError> {
    append_event_v2(dir, sub, signer, fields, None)
}

/// [`append_v2`] to a ledger that holds the kinds `accept` takes and no others (see [`last_record_is_of`]).
pub fn append_v2_of(
    dir: &Path,
    sub: &str,
    signer: &dyn CheckpointSigner,
    fields: &EventFields,
    accept: fn(Kind) -> bool,
) -> Result<Receipt, NodeError> {
    append_event_v2(dir, sub, signer, fields, Some(accept))
}

fn append_event_v2(
    dir: &Path,
    sub: &str,
    signer: &dyn CheckpointSigner,
    fields: &EventFields,
    accept: Option<fn(Kind) -> bool>,
) -> Result<Receipt, NodeError> {
    #[cfg(feature = "faults")]
    arm_faults();
    let record = event_record(signer, fields)?;
    let mut r = append_raw_v2(dir, sub, signer, &record, fields.ts, accept)?;
    r.subject_hash = fields.subject_hash.clone();
    Ok(r)
}

/// The signed event as an encoded record, labelled with its kind.
fn event_record(signer: &dyn CheckpointSigner, fields: &EventFields) -> Result<Vec<u8>, NodeError> {
    let label = fields.kind.as_str();
    let payload = encode_event(
        &sign_event(&Dyn(signer), fields).map_err(|e| NodeError::Io(format!("{e:?}")))?,
    )
    .map_err(|e| NodeError::Io(format!("{e:?}")))?;
    encode_record(&payload, Some(label)).map_err(|_| NodeError::Invalid("record too large".into()))
}

/// [`append_v2`] into a store the caller has already opened for writing, so it holds the writer lock: a caller can check the
/// records and append, and read the receipt, under one hold of the lock. (A warm writer kept for this ledger sees the files
/// changed at its next append and opens them in full again.)
pub fn append_v2_to(
    store: &mut FileStore,
    signer: &dyn CheckpointSigner,
    fields: &EventFields,
) -> Result<Receipt, NodeError> {
    let record = event_record(signer, fields)?;
    let mut r = append_record_v2_to(store, signer, &record, fields.ts)?;
    r.subject_hash = fields.subject_hash.clone();
    Ok(r)
}

/// Append one already encoded record to the ledger `dir/sub` with a signed v2 checkpoint (see [`append_v2`]); the receipt's subject
/// hash is empty.
pub fn append_record_v2(
    dir: &Path,
    sub: &str,
    signer: &dyn CheckpointSigner,
    record: &[u8],
    ts: u64,
) -> Result<Receipt, NodeError> {
    append_raw_v2(dir, sub, signer, record, ts, None)
}

fn append_raw_v2(
    dir: &Path,
    sub: &str,
    signer: &dyn CheckpointSigner,
    record: &[u8],
    ts: u64,
    accept: Option<fn(Kind) -> bool>,
) -> Result<Receipt, NodeError> {
    append_record(
        &dir.join(sub),
        record,
        "",
        &signer.pubkey_hex(),
        accept,
        |w, root, size| {
            next_v2(w.last_checkpoint(), signer, &root, size, ts).map(AnyCheckpoint::V2)
        },
    )
}

/// [`append_record_v2`] into a store the caller has already opened for writing (it holds the writer lock). A record left without its
/// checkpoint by an earlier crash is set aside first. Refused when the last checkpoint is not signed with the signer's key, however
/// the store was opened.
pub fn append_record_v2_to(
    store: &mut FileStore,
    signer: &dyn CheckpointSigner,
    record: &[u8],
    ts: u64,
) -> Result<Receipt, NodeError> {
    store
        .last_checkpoint_is_of(&signer.pubkey_hex())
        .map_err(|e| match e {
            LedgerError::Verify(m) => NodeError::Verify(m),
            e => NodeError::Store(StoreStage::Open, format!("{e:?}")),
        })?;
    no_version_2(record)?;
    version_1_only(store)?;
    append_checked(store, signer, record, ts)
}

/// Signs the checkpoint that a stopped writer left out, over the one record after the last checkpoint of a store the caller has opened
/// for writing. The caller has looked at that record and answers for it. Nothing is written when no record waits, and more than one is
/// refused, as an append refuses it.
pub fn finish_uncovered(
    store: &mut FileStore,
    signer: &dyn CheckpointSigner,
    ts: u64,
) -> Result<(), NodeError> {
    let at = |stage| move |e: LedgerError| NodeError::Store(stage, format!("{e:?}"));
    store
        .last_checkpoint_is_of(&signer.pubkey_hex())
        .map_err(at(StoreStage::Open))?;
    version_1_only(store)?;
    if may_set_aside(store)? == store.len() {
        return Ok(());
    }
    let (record, before) = store
        .len()
        .checked_sub(1)
        .and_then(|n| Some((store.record(n)?, n)))
        .ok_or_else(|| NodeError::Io("store changed while reading".into()))?;
    let cp = sign_next(store, before, signer, &record, ts)?;
    store.sync_records().map_err(at(StoreStage::Append))?;
    store
        .put_checkpoint_v2(&cp)
        .map_err(at(StoreStage::Checkpoint))
}

/// Writes `record`, which the caller has checked, under a v2 checkpoint of every record. What an earlier crash left without its
/// checkpoint is set aside first.
fn append_checked(
    store: &mut FileStore,
    signer: &dyn CheckpointSigner,
    record: &[u8],
    ts: u64,
) -> Result<Receipt, NodeError> {
    let set_aside = set_aside_uncovered(store)?;
    let cp = sign_next(store, store.len(), signer, record, ts)?;
    let mut r = write_signed(store, &cp, |s| s.append(record))?;
    r.set_aside = set_aside;
    Ok(r)
}

/// The signed v2 checkpoint over the first `records` records of the store and `record` after them. Nothing is written.
fn sign_next(
    store: &FileStore,
    records: usize,
    signer: &dyn CheckpointSigner,
    record: &[u8],
    ts: u64,
) -> Result<CheckpointV2, NodeError> {
    let mut leaves = Vec::with_capacity(records + 1);
    for i in 0..records {
        leaves.push(leaf_hash(&store.record(i).ok_or_else(|| {
            NodeError::Io("store changed while reading".into())
        })?));
    }
    leaves.push(leaf_hash(record));
    let root = merkle_root(&leaves).ok_or_else(|| NodeError::Io("empty tree".into()))?;
    next_v2(
        store.any_checkpoints().last(),
        signer,
        &root,
        leaves.len(),
        ts,
    )
}

/// The signed v2 checkpoint that follows `last`, over `size` records with the root `root`.
fn next_v2(
    last: Option<&AnyCheckpoint>,
    signer: &dyn CheckpointSigner,
    root: &Hash,
    size: usize,
    ts: u64,
) -> Result<CheckpointV2, NodeError> {
    let (counter, prev, last_time) = match last {
        // a ledger that has moved to v3 is not written by this version's v2 writer (it would be a downgrade)
        Some(AnyCheckpoint::V3(_)) => return Err(after_v3()),
        Some(AnyCheckpoint::V2(c)) => (c.counter + 1, c.chain_digest(), c.timestamp),
        Some(AnyCheckpoint::V1(c)) => (1, [0u8; 32], c.timestamp),
        None => (1, [0u8; 32], 0),
    };
    let ts = ts.max(last_time);
    sign_v2(&Dyn(signer), counter, &prev, root, size, ts).map_err(|e| NodeError::Io(e.to_string()))
}

/// Writes the record, with `write`, and then its checkpoint.
fn write_signed(
    store: &mut FileStore,
    cp: &CheckpointV2,
    write: impl FnOnce(&mut FileStore) -> Result<usize, LedgerError>,
) -> Result<Receipt, NodeError> {
    let index = write(store).map_err(|e| NodeError::Store(StoreStage::Append, format!("{e:?}")))?;
    #[cfg(feature = "faults")]
    entropa_ledger::faults::abort_at("after-record");
    store
        .put_checkpoint_v2(cp)
        .map_err(|e| NodeError::Store(StoreStage::Checkpoint, format!("{e:?}")))?;
    #[cfg(feature = "faults")]
    entropa_ledger::faults::abort_at("after-checkpoint");
    Ok(Receipt {
        index: index as u64,
        subject_hash: String::new(),
        size: cp.size as u64,
        root: hex::encode(cp.root),
        repairs: store.repairs().to_vec(),
        set_aside: Vec::new(),
    })
}

/// Re-read every record and checkpoint of `dir/sub` under `pubkey_hex`; `accept` says which event kinds the ledger may hold.
pub fn verify_ledger(
    dir: &Path,
    sub: &str,
    accept: fn(Kind) -> bool,
    pubkey_hex: &str,
) -> Result<String, NodeError> {
    open_verified(dir, sub, accept, pubkey_hex).map(|(line, _)| line)
}

/// [`verify_ledger`], and the store it read and checked (`None` only while there is no ledger yet). Whatever is said about the
/// ledger beside that line (its root, its records) must come from this store: opened again, the ledger may hold records a writer
/// has added since, which the line does not count and whose signatures nobody checked.
pub fn open_verified(
    dir: &Path,
    sub: &str,
    accept: fn(Kind) -> bool,
    pubkey_hex: &str,
) -> Result<(String, Option<FileStore>), NodeError> {
    // a verify is a full read, and the next append of this process checks the whole ledger again too
    warm_map().remove(&dir.join(sub));
    match open_level(&dir.join(sub))? {
        Some((store, false)) => Ok((verify_store(&store, accept, pubkey_hex)?, Some(store))),
        Some((store, true)) => {
            verify_sealed(store, accept, pubkey_hex).map(|(line, s)| (line, Some(s)))
        }
        // a directory without the ledger yet answers as the empty ledger (nothing is created); one that is there but does not open is an error
        None => Ok(("OK records=0 checkpoints=0".to_string(), None)),
    }
}

/// The checks of [`verify_ledger`] on a [`Growth::Sealed`] look: the line and the store are about the part its last checkpoint counts. The
/// record that waits above it is checked too: what is no record of this ledger is not a writer's.
fn verify_sealed(
    store: FileStore,
    accept: fn(Kind) -> bool,
    pubkey_hex: &str,
) -> Result<(String, FileStore), NodeError> {
    verify_first(&store, store.len(), accept, pubkey_hex)?;
    let store = store.sealed_part();
    Ok((ok_line(&store), store))
}

/// For a server that judges copies of a ledger, made one after the other: takes the next copy into `looks`, and gives its sealed part,
/// verified, when it is an answer. None: this copy is none, and what its verify says stands.
pub fn open_sealed(
    dir: &Path,
    sub: &str,
    accept: fn(Kind) -> bool,
    pubkey_hex: &str,
    looks: &mut Looks,
) -> Result<Option<(String, FileStore)>, NodeError> {
    match FileStore::look(&dir.join(sub)) {
        Ok(Some((store, _))) if looks.next(&store) == Growth::Sealed => {
            verify_sealed(store, accept, pubkey_hex).map(Some)
        }
        _ => Ok(None),
    }
}

/// How long [`open_level`] waits between two looks at the files,
const LEVEL_WAIT: std::time::Duration = std::time::Duration::from_millis(5);
/// giving up after this many looks in a row that found no file changed,
const LEVEL_IDLE_WAITS: u32 = 100;
/// or after it has looked at the ledger this many times.
const LEVEL_READS: u32 = 10;

/// What the looks for one answer have seen of a ledger that another program may be writing.
#[derive(Debug, Default)]
pub struct Looks {
    /// The highest number of records that a checkpoint counted, and how many records there were then, with their root.
    highest: Option<(usize, usize, Option<Hash>)>,
}
/// What one more look at a ledger says about the looks before it.
#[derive(Debug, PartialEq, Eq)]
pub enum Growth {
    /// A newer checkpoint, with one record at most above it: the part it counts is a state this ledger had while it was written.
    Sealed,
    /// The first look, or no newer checkpoint, or more than one record above it.
    NotYet,
    /// What was seen before is no longer there: an older state, or another ledger, was put in its place.
    Another,
}
impl Looks {
    /// Takes the next look. A checkpoint is newer only above every one seen before, so a record that goes on waiting while its file
    /// only gets longer is never an answer.
    pub fn next(&mut self, store: &FileStore) -> Growth {
        let covered = covered_records(store);
        let said = match self.highest {
            None => Growth::NotYet,
            Some((highest, there, root)) => {
                if covered < highest || store.root_of_first(there) != root {
                    return Growth::Another;
                }
                if covered > highest && store.len() - covered <= 1 {
                    Growth::Sealed
                } else {
                    Growth::NotYet
                }
            }
        };
        self.highest = Some((covered, store.len(), store.root_of_first(store.len())));
        said
    }
}

/// Opens the ledger for reading only; `true` with it says that only the part which its last checkpoint counts is the answer. A record
/// is written before the checkpoint over it, so a look beside a writer can end between the two. Then the ledger is looked at again
/// once a file has changed, until the last checkpoint covers every record. When the looks are used up and it still grows, the newest
/// [`Growth::Sealed`] look is the answer. When nothing changes any more it is opened as a ledger at rest: a record that still has no
/// checkpoint is in the store returned, for the caller to refuse.
fn open_level(ledger: &Path) -> Result<Option<(FileStore, bool)>, NodeError> {
    let mut looks = Looks::default();
    let mut sealed = None;
    for n in 1..=LEVEL_READS {
        // what a look refuses is said by the opening below
        let Ok(look) = FileStore::look(ledger) else {
            sealed = None;
            break;
        };
        let Some((store, cut)) = look else {
            return Ok(None);
        };
        if !cut && covered_records(&store) == store.len() {
            return Ok(Some((store, false)));
        }
        let growth = looks.next(&store);
        if growth == Growth::Another {
            sealed = None;
        }
        if n < LEVEL_READS && !changes(&store) {
            sealed = None;
            break;
        }
        if growth == Growth::Sealed {
            sealed = Some(store);
        }
    }
    if let Some(store) = sealed {
        return Ok(Some((store, true)));
    }
    let store = FileStore::open_if_there(ledger)
        .map_err(|e| NodeError::Store(StoreStage::Open, format!("{e:?}")))?;
    Ok(store.map(|s| (s, false)))
}

/// Opens a ledger of which no part may be left out, for reading only: it is looked at again, as often as for [`open_verified`], until its last
/// checkpoint covers every record. The store is not checked. What stays without a checkpoint is in it, for the caller to refuse. When a
/// later look, or the last opening, does not find everything that an earlier one read, counted by a checkpoint or not, it is refused
/// ([`NodeError::Verify`]).
pub fn open_whole(ledger: &Path) -> Result<Option<FileStore>, NodeError> {
    let mut before = ReadBefore::default();
    for n in 1..=LEVEL_READS {
        // what a look refuses is said by the opening below
        let Ok(look) = FileStore::look_after(ledger, &mut before) else {
            break;
        };
        let Some((store, cut)) = look else {
            return Ok(None);
        };
        if !cut && covered_records(&store) == store.len() {
            return Ok(Some(store));
        }
        if n == LEVEL_READS || !changes(&store) {
            break;
        }
    }
    FileStore::open_if_there_after(ledger, &mut before).map_err(|e| {
        if before.gone() {
            NodeError::Verify(
                "what was read of it a moment ago is no longer there: a repair set a line aside, or an older copy or another ledger was put in its place. Ask again"
                    .into(),
            )
        } else {
            NodeError::Store(StoreStage::Open, format!("{e:?}"))
        }
    })
}

/// Waits until a file of the ledger is not as `store` read it; false when nothing changed for [`LEVEL_IDLE_WAITS`] waits.
fn changes(store: &FileStore) -> bool {
    for _ in 0..LEVEL_IDLE_WAITS {
        if store.files_changed() {
            return true;
        }
        std::thread::sleep(LEVEL_WAIT);
    }
    store.files_changed()
}

/// The checks of [`verify_ledger`] on a store already open (a file store, or a store made from bytes already read): every record
/// decodes, verifies under `pubkey_hex` and is a kind `accept` takes, every checkpoint verifies, and the last one covers every record.
pub fn verify_store<S: LedgerStore>(
    store: &S,
    accept: fn(Kind) -> bool,
    pubkey_hex: &str,
) -> Result<String, NodeError> {
    verify_first(store, store.len(), accept, pubkey_hex)?;
    if store.checkpoints().last().map_or(0, |c| c.size) != store.len() {
        return Err(NodeError::Verify(
            "the last checkpoint does not cover every record".into(),
        ));
    }
    Ok(ok_line(store))
}

fn ok_line<S: LedgerStore>(store: &S) -> String {
    format!(
        "OK records={} checkpoints={}",
        store.len(),
        store.checkpoints().len()
    )
}

/// The checks of [`verify_store`] on the records a checkpoint covers: the one more that a stopped writer may have left, and that the
/// next append sets aside, is not looked at. For a writer, before it goes on.
pub fn verify_covered(
    store: &FileStore,
    accept: fn(Kind) -> bool,
    pubkey_hex: &str,
) -> Result<(), NodeError> {
    verify_first(store, covered_records(store), accept, pubkey_hex)
}

fn verify_first<S: LedgerStore>(
    store: &S,
    records: usize,
    accept: fn(Kind) -> bool,
    pubkey_hex: &str,
) -> Result<(), NodeError> {
    let v = |m: String| Err(NodeError::Verify(m));
    let mut rules = OwnerRules::new(LedgerKind::of(accept));
    for i in 0..records {
        let Some(rec) = store.record(i) else {
            return v(format!("record {i} is missing"));
        };
        let Ok((payload, label)) = decode_record(&rec) else {
            return v(format!("record {i}: undecodable"));
        };
        // a record that is not an event is not a forgery: say which of the two it is
        let ev = match verify_any(&payload, pubkey_hex) {
            Ok(ev) => ev,
            Err(LedgerError::Verify(m)) if m == OTHER_KEY_ID => {
                return v(format!("record {i}: {m}"));
            }
            Err(LedgerError::Verify(_)) => {
                return v(format!("record {i}: signature does not verify"));
            }
            Err(_) => return v(format!("record {i}: the event does not decode")),
        };
        // which rule an owner's record breaks is said before it is called a wrong kind
        if let Err(why) = rules.next(&ev) {
            return v(format!("record {i}: {why}"));
        }
        if !ev.fits(accept) || label.as_deref() != Some(ev.kind()) {
            return v(format!("record {i}: not an accepted kind for this ledger"));
        }
    }
    for (n, cp) in store.any_checkpoints().iter().enumerate() {
        let ok = match cp {
            AnyCheckpoint::V1(c) => c.verify_signature(pubkey_hex),
            AnyCheckpoint::V2(c) => c.verify_signature(pubkey_hex),
            AnyCheckpoint::V3(c) => c.verify_signature(pubkey_hex),
        };
        if !ok {
            return v(format!("checkpoint {n}: signature does not verify"));
        }
    }
    Ok(())
}
