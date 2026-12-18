//! NODECORE (a stage record (not published)): the ONE network-free implementation of "validate a request, sign it, append it with a signed checkpoint" and "re-read a ledger and check
//! every signature". The request parser is strict: a duplicated key is refused in every schema (decision D1, the reviewer 2026-11-16). No network, no KMS, no clock except the default `ts`.
use entropa_core::anchor::{sign_v2, AnyCheckpoint};
use entropa_core::merkle::{leaf_hash, root as merkle_root};
use entropa_core::transparency_log::{decode_record, encode_record, TransparencyLog};
use entropa_core::{CheckpointSigner, SignError};
use entropa_ledger::{
    council_fields, decode_event, encode_event, evidence_fields, platinum_fields, sign_event,
    verify_event, AgentMeta, ControlCode, CouncilStep, Decision, EventFields, EvidenceRecord,
    FileStore, Handle, Kind, LabelCode, LedgerStore, PlatinumDecision, Provider, ReasonCode,
};
use serde_json::Value;
use std::path::Path;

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

/// Set aside the records no checkpoint covers (a writer died between a record line and its checkpoint), so the store again
/// holds only acknowledged, checkpointed records before this append is written.
fn set_aside_uncovered(store: &mut FileStore) -> Result<Vec<String>, NodeError> {
    let covered = match store.any_checkpoints().last() {
        Some(AnyCheckpoint::V1(c)) => c.size,
        Some(AnyCheckpoint::V2(c)) => c.size,
        None => 0,
    };
    store
        .set_aside_records_after(covered)
        .map(|line| line.into_iter().collect())
        .map_err(|e| NodeError::Store(StoreStage::Open, format!("{e:?}")))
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
        self.0.try_sign_hex(msg)
    }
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

/// Sign the event, append it to the ledger `dir/sub` with a signed checkpoint (signed BEFORE anything is written).
pub fn append(
    dir: &Path,
    sub: &str,
    signer: &dyn CheckpointSigner,
    fields: &EventFields,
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
    let mut store = FileStore::open(&dir.join(sub))
        .map_err(|e| NodeError::Store(StoreStage::Open, format!("{e:?}")))?;
    let set_aside = set_aside_uncovered(&mut store)?;
    // a v1 checkpoint may not follow a v2 one (a downgrade): refuse BEFORE the record is written, so no record is left without its checkpoint
    if matches!(store.any_checkpoints().last(), Some(AnyCheckpoint::V2(_))) {
        return Err(NodeError::Store(
            StoreStage::Checkpoint,
            "a v1 checkpoint cannot follow a v2 checkpoint".into(),
        ));
    }
    let mut tlog = TransparencyLog::new();
    for i in 0..store.len() {
        tlog.append(
            &store
                .record(i)
                .ok_or_else(|| NodeError::Io("store changed while reading".into()))?,
        );
    }
    tlog.append(&record);
    let cp = tlog
        .checkpoint_with(&Dyn(signer), fields.ts)
        .map_err(|e| NodeError::Io(e.to_string()))?;
    let index = store
        .append(&record)
        .map_err(|e| NodeError::Store(StoreStage::Append, format!("{e:?}")))?;
    #[cfg(feature = "faults")]
    entropa_ledger::faults::abort_at("after-record");
    store
        .put_checkpoint(&cp)
        .map_err(|e| NodeError::Store(StoreStage::Checkpoint, format!("{e:?}")))?;
    #[cfg(feature = "faults")]
    entropa_ledger::faults::abort_at("after-checkpoint");
    Ok(Receipt {
        index: index as u64,
        subject_hash: fields.subject_hash.clone(),
        size: cp.size as u64,
        root: hex::encode(cp.root),
        repairs: store.repairs().to_vec(),
        set_aside,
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
    #[cfg(feature = "faults")]
    arm_faults();
    let label = fields.kind.as_str();
    let payload = encode_event(
        &sign_event(&Dyn(signer), fields).map_err(|e| NodeError::Io(format!("{e:?}")))?,
    )
    .map_err(|e| NodeError::Io(format!("{e:?}")))?;
    let record = encode_record(&payload, Some(label))
        .map_err(|_| NodeError::Invalid("record too large".into()))?;
    let mut store = FileStore::open(&dir.join(sub))
        .map_err(|e| NodeError::Store(StoreStage::Open, format!("{e:?}")))?;
    let set_aside = set_aside_uncovered(&mut store)?;
    let mut leaves = Vec::with_capacity(store.len() + 1);
    for i in 0..store.len() {
        leaves.push(leaf_hash(&store.record(i).ok_or_else(|| {
            NodeError::Io("store changed while reading".into())
        })?));
    }
    leaves.push(leaf_hash(&record));
    let root = merkle_root(&leaves).ok_or_else(|| NodeError::Io("empty tree".into()))?;
    let (counter, prev, last_time) = match store.any_checkpoints().last() {
        Some(AnyCheckpoint::V2(c)) => (c.counter + 1, c.chain_digest(), c.timestamp),
        Some(AnyCheckpoint::V1(c)) => (1, [0u8; 32], c.timestamp),
        None => (1, [0u8; 32], 0),
    };
    let cp = sign_v2(
        &Dyn(signer),
        counter,
        &prev,
        &root,
        leaves.len(),
        fields.ts.max(last_time),
    )
    .map_err(|e| NodeError::Io(e.to_string()))?;
    let index = store
        .append(&record)
        .map_err(|e| NodeError::Store(StoreStage::Append, format!("{e:?}")))?;
    store
        .put_checkpoint_v2(&cp)
        .map_err(|e| NodeError::Store(StoreStage::Checkpoint, format!("{e:?}")))?;
    Ok(Receipt {
        index: index as u64,
        subject_hash: fields.subject_hash.clone(),
        size: cp.size as u64,
        root: hex::encode(cp.root),
        repairs: store.repairs().to_vec(),
        set_aside,
    })
}

/// Re-read every record and checkpoint of `dir/sub` under `pubkey_hex`; `accept` says which event kinds the ledger may hold.
pub fn verify_ledger(
    dir: &Path,
    sub: &str,
    accept: fn(Kind) -> bool,
    pubkey_hex: &str,
) -> Result<String, NodeError> {
    // a directory without the ledger yet answers as the empty ledger it always did (it used to create the directory to get there; now nothing is created)
    if !dir.join(sub).is_dir() {
        return Ok("OK records=0 checkpoints=0".to_string());
    }
    let v = |m: String| Err(NodeError::Verify(m));
    let store = FileStore::open_read_only(&dir.join(sub))
        .map_err(|e| NodeError::Store(StoreStage::Open, format!("{e:?}")))?;
    for i in 0..store.len() {
        let Some(rec) = store.record(i) else {
            return v(format!("record {i} is missing"));
        };
        let Ok((payload, label)) = decode_record(&rec) else {
            return v(format!("record {i}: undecodable"));
        };
        // a record that is not an event is not a forgery: say which of the two it is
        if decode_event(&payload).is_err() {
            return v(format!("record {i}: the event does not decode"));
        }
        let Ok(ev) = verify_event(&payload, pubkey_hex) else {
            return v(format!("record {i}: signature does not verify"));
        };
        if !accept(ev.fields.kind) || label.as_deref() != Some(ev.fields.kind.as_str()) {
            return v(format!("record {i}: not an accepted kind for this ledger"));
        }
    }
    let cps = store.checkpoints();
    for (n, cp) in store.any_checkpoints().iter().enumerate() {
        let ok = match cp {
            AnyCheckpoint::V1(c) => c.verify_signature(pubkey_hex),
            AnyCheckpoint::V2(c) => c.verify_signature(pubkey_hex),
        };
        if !ok {
            return v(format!("checkpoint {n}: signature does not verify"));
        }
    }
    if cps.last().map_or(0, |c| c.size) != store.len() {
        return v("the last checkpoint does not cover every record".into());
    }
    Ok(format!(
        "OK records={} checkpoints={}",
        store.len(),
        cps.len()
    ))
}
