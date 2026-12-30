//! The event: fields, canonical bytes, signature, strict decoder.

use crate::vocab::{
    ControlCode, Decision, Handle, Kind, LabelCode, Provider, ReasonCode, RoleCode, Severity,
    Tenant, WorkCode,
};
use crate::{LedgerError, EVENT_TYPE, MAX_EVENT_BYTES};
use entropa_core::CheckpointSigner;
use serde_json::{json, Map, Value};

/// Largest integer a JSON number may carry (2^53 - 1).
pub(crate) const MAX_SAFE_INT: u64 = (1 << 53) - 1;

/// Model call metadata: counts and ids only, never prompts or answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentMeta {
    /// Provider.
    pub provider: Provider,
    /// Model id token (letters, digits and `. _ : / -`, at most 64).
    pub model_id: String,
    /// Input tokens.
    pub input_tokens: u64,
    /// Output tokens.
    pub output_tokens: u64,
    /// Cost in millionths of a dollar.
    pub cost_micro_usd: u64,
}

/// Evidence metadata: the control supported and three counts whose meaning depends on the kind
/// (run: input, valid, quarantined; check: tests, passed, failed; access: requested, returned, masked).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceMeta {
    /// The control this evidence supports.
    pub control: ControlCode,
    /// Total items examined.
    pub total: u64,
    /// Items that passed or were returned.
    pub passed: u64,
    /// Items flagged, quarantined or masked.
    pub flagged: u64,
}

/// Work metadata, for work events only: closed codes, ids, hashes and counts; there is no free-text field.
/// Which of the optional fields an event must carry depends on `event` (see [`work_shape`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkMeta {
    /// What is recorded.
    pub event: WorkCode,
    /// The subject of the token that wrote it, `[a-z0-9._-]{1,64}`.
    pub subject: String,
    /// The id of that token, 32 lowercase hex.
    pub token_id: String,
    /// A stage id or finding id, `[a-z0-9._-]{1,64}`.
    pub id: Option<String>,
    /// A commit, 40 lowercase hex.
    pub commit: Option<String>,
    /// A second commit (the red commit of a green one), 40 lowercase hex.
    pub other_commit: Option<String>,
    /// A sha256 (site, set, command or branch name hash), 64 lowercase hex.
    pub sha256: Option<String>,
    /// A second sha256 (the report of a sealed run), 64 lowercase hex.
    pub other_sha256: Option<String>,
    /// A pull request number.
    pub pr: Option<u64>,
    /// Counts; their number and meaning depend on `event`.
    pub counts: Vec<u64>,
    /// A finding's severity.
    pub severity: Option<Severity>,
}

/// Whether a work field is required, allowed or absent for an event.
#[derive(Clone, Copy)]
enum Need {
    Required,
    Optional,
    Absent,
}
fn need<T>(x: &Option<T>, n: Need) -> bool {
    match n {
        Need::Required => x.is_some(),
        Need::Optional => true,
        Need::Absent => x.is_none(),
    }
}
/// `[a-z0-9._-]{1,64}`.
pub(crate) fn work_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// Check that a work record carries exactly the fields its event needs, each in its format.
pub fn work_shape(m: &WorkMeta) -> Result<(), LedgerError> {
    use Need::{Absent as N, Optional as O, Required as R};
    use WorkCode::*;
    let bad = |f: &str| Err(invalid(&format!("work.{f}"), "not the shape of this event"));
    if !work_name(&m.subject) {
        return bad("subject");
    }
    if !lower_hex(&m.token_id, 32) {
        return bad("token_id");
    }
    // id, commit, other_commit, sha256, other_sha256, pr, severity, number of counts
    let (id, c, oc, s, os, pr, sev, n) = match m.event {
        StageAccepted => (R, R, N, N, N, N, N, 0),
        PrOpened | PrMerged => (N, R, N, N, N, R, N, 0),
        SiteReleased => (N, R, N, R, N, N, N, 0),
        RedCommit => (N, R, N, R, N, N, N, 2),
        GreenCommit => (N, R, R, N, N, N, N, 2),
        TestRun => (N, R, N, R, N, N, N, 3),
        SealedRun => (N, R, N, R, R, N, N, 0),
        Finding => (R, O, N, O, N, N, R, 0),
    };
    let present = [
        ("id", need(&m.id, id)),
        ("commit", need(&m.commit, c)),
        ("other_commit", need(&m.other_commit, oc)),
        ("sha256", need(&m.sha256, s)),
        ("other_sha256", need(&m.other_sha256, os)),
        ("pr", need(&m.pr, pr)),
        ("severity", need(&m.severity, sev)),
    ];
    if let Some((f, _)) = present.iter().find(|(_, ok)| !ok) {
        return bad(f);
    }
    if m.id.as_deref().is_some_and(|x| !work_name(x)) {
        return bad("id");
    }
    for (f, v, len) in [
        ("commit", &m.commit, 40),
        ("other_commit", &m.other_commit, 40),
        ("sha256", &m.sha256, 64),
        ("other_sha256", &m.other_sha256, 64),
    ] {
        if v.as_deref().is_some_and(|x| !lower_hex(x, len)) {
            return bad(f);
        }
    }
    if m.pr.is_some_and(|p| p == 0 || p > MAX_SAFE_INT) {
        return bad("pr");
    }
    if m.counts.len() != n || m.counts.iter().any(|&x| x > MAX_SAFE_INT) {
        return bad("counts");
    }
    // a red commit has at least one failing test, and no more than it has tests
    if m.event == RedCommit && (m.counts[0] == 0 || m.counts[0] > m.counts[1]) {
        return bad("counts");
    }
    // a green commit has no failed test. Its `other_commit` names the red commit it answers; that the ledger holds that red commit
    // is NOT checked (a green may be recorded without its red)
    if m.event == GreenCommit && m.counts[1] != 0 {
        return bad("counts");
    }
    Ok(())
}
pub(crate) fn work_value(w: &WorkMeta) -> Value {
    json!({"event": w.event.as_str(), "subject": w.subject, "token_id": w.token_id, "id": w.id, "commit": w.commit,
        "other_commit": w.other_commit, "sha256": w.sha256, "other_sha256": w.other_sha256, "pr": w.pr,
        "counts": w.counts, "severity": w.severity.map(Severity::as_str)})
}
/// Canonical bytes of the work block alone (the subject hash of a work event is taken over them).
fn work_canonical(w: &WorkMeta) -> String {
    canonical_json(&work_value(w))
}
/// The subject hash of a work event: `BLAKE3("entropa-work-subject-v1" 0x00 || canonical work block)`.
pub(crate) fn work_subject(w: &WorkMeta) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"entropa-work-subject-v1\0");
    h.update(work_canonical(w).as_bytes());
    h.finalize().to_hex().to_string()
}
const WORK_KEYS: [&str; 11] = [
    "event",
    "subject",
    "token_id",
    "id",
    "commit",
    "other_commit",
    "sha256",
    "other_sha256",
    "pr",
    "counts",
    "severity",
];
pub(crate) fn decode_work(v: &Value) -> Result<WorkMeta, LedgerError> {
    let w = exact(v, "work", &WORK_KEYS)?;
    let opt_token = |k: &str| -> Result<Option<String>, LedgerError> {
        match &w[k] {
            Value::Null => Ok(None),
            Value::String(s) if work_name(s) => Ok(Some(s.clone())),
            _ => Err(invalid(&format!("work.{k}"), "must be a short name")),
        }
    };
    let counts = w["counts"]
        .as_array()
        .ok_or_else(|| invalid("work.counts", "must be a list"))?
        .iter()
        .map(|x| int(x, "work.counts"))
        .collect::<Result<Vec<u64>, _>>()?;
    let m = WorkMeta {
        event: closed(&w["event"], "work.event", WorkCode::parse)?,
        subject: opt_token("subject")?.ok_or_else(|| invalid("work.subject", "required"))?,
        token_id: hex_str(&w["token_id"], "work.token_id", 32)?,
        id: opt_token("id")?,
        commit: opt_hex(&w["commit"], "work.commit", 40)?,
        other_commit: opt_hex(&w["other_commit"], "work.other_commit", 40)?,
        sha256: opt_hex(&w["sha256"], "work.sha256", 64)?,
        other_sha256: opt_hex(&w["other_sha256"], "work.other_sha256", 64)?,
        pr: if w["pr"].is_null() {
            None
        } else {
            Some(int(&w["pr"], "work.pr")?)
        },
        counts,
        severity: closed_opt(&w["severity"], "work.severity", Severity::parse)?,
    };
    work_shape(&m)?;
    Ok(m)
}

/// The signed fields of an event (everything except the signature). `synthetic` is always true.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventFields {
    /// Kind.
    pub kind: Kind,
    /// Tenant.
    pub tenant: Tenant,
    /// The signer's key id (16 lowercase hex); for a directory event, the registered actor's key id.
    pub key_id: String,
    /// The actor's public handle.
    pub handle: Handle,
    /// Unix seconds.
    pub ts: u64,
    /// 64 lowercase hex: hash of the subject.
    pub subject_hash: String,
    /// Label code.
    pub label: LabelCode,
    /// Decision code.
    pub decision: Decision,
    /// Reason code.
    pub reason: ReasonCode,
    /// 64 hex: hash of a related approval request, if any.
    pub approval_ref: Option<String>,
    /// Model metadata, for agent invocations.
    pub agent: Option<AgentMeta>,
    /// Role, for directory events.
    pub role: Option<RoleCode>,
    /// Who attests for this actor, for directory events.
    pub attested_by: Option<Handle>,
    /// 16 hex fingerprint of the public key, for directory events.
    pub pubkey_fingerprint: Option<String>,
    /// Evidence metadata, for the evidence kinds only.
    pub evidence: Option<EvidenceMeta>,
    /// Work metadata, for work events only.
    pub work: Option<WorkMeta>,
}

/// A signed event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// The signed fields.
    pub fields: EventFields,
    /// ML-DSA signature, lowercase hex.
    pub sig: String,
}

pub(crate) fn invalid(field: &str, rule: &str) -> LedgerError {
    LedgerError::Invalid(format!("{field}: {rule}"))
}

/// JSON text with object keys sorted at every level and no whitespace.
pub(crate) fn canonical_json(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap_or_default(),
                        canonical_json(&m[k])
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(a) => format!(
            "[{}]",
            a.iter().map(canonical_json).collect::<Vec<_>>().join(",")
        ),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn fields_value(f: &EventFields) -> Value {
    let mut v = json!({
        "v": 1, "type": EVENT_TYPE, "synthetic": true,
        "kind": f.kind.as_str(), "tenant": f.tenant.as_str(), "key_id": f.key_id, "handle": f.handle.as_str(),
        "ts": f.ts, "subject_hash": f.subject_hash, "label": f.label.as_str(), "decision": f.decision.as_str(),
        "reason": f.reason.as_str(), "approval_ref": f.approval_ref,
        "agent": f.agent.as_ref().map(|a| json!({"provider": a.provider.as_str(), "model_id": a.model_id,
            "input_tokens": a.input_tokens, "output_tokens": a.output_tokens, "cost_micro_usd": a.cost_micro_usd})),
        "role": f.role.map(RoleCode::as_str), "attested_by": f.attested_by.map(Handle::as_str),
        "pubkey_fingerprint": f.pubkey_fingerprint,
    });
    // Only evidence events carry the key, so every earlier event keeps its exact canonical bytes.
    if let (Some(e), Value::Object(m)) = (&f.evidence, &mut v) {
        m.insert(
            "evidence".into(),
            json!({"control": e.control.as_str(), "total": e.total, "passed": e.passed, "flagged": e.flagged}),
        );
    }
    // Only work events carry the key, likewise.
    if let (Some(w), Value::Object(m)) = (&f.work, &mut v) {
        m.insert("work".into(), work_value(w));
    }
    v
}

/// Canonical bytes of an event without its signature: keys sorted, no whitespace.
pub fn event_canonical_bytes(f: &EventFields) -> Vec<u8> {
    canonical_json(&fields_value(f)).into_bytes()
}

/// The signed digest: `BLAKE3("entropa-explorer-event-v1" 0x00 || u32be(len) || canonical)`.
pub fn event_digest(canonical: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"entropa-explorer-event-v1\0");
    h.update(&(canonical.len() as u32).to_be_bytes());
    h.update(canonical);
    *h.finalize().as_bytes()
}

/// Sign an event.
pub fn sign_event(signer: &impl CheckpointSigner, f: &EventFields) -> Result<Event, LedgerError> {
    let digest = event_digest(&event_canonical_bytes(f));
    let sig = signer
        .try_sign_hex(&digest)
        .map_err(|e| LedgerError::Sign(e.to_string()))?;
    Ok(Event {
        fields: f.clone(),
        sig,
    })
}

/// The one text an event is written as: its fields and signature as canonical JSON. The reader accepts no other text for it.
fn canonical_text(e: &Event) -> String {
    let mut v = fields_value(&e.fields);
    if let Value::Object(m) = &mut v {
        m.insert("sig".into(), json!(e.sig));
    }
    canonical_json(&v)
}

/// The record payload (JSON text) of a signed event.
pub fn encode_event(e: &Event) -> Result<String, LedgerError> {
    let text = canonical_text(e);
    if text.len() > MAX_EVENT_BYTES {
        return Err(LedgerError::Limit("event is too large".into()));
    }
    // the writer's backstop: never hand out a payload the reader would refuse or read differently, whoever built the
    // fields (one such record would make every later verification of its ledger fail, and the ledger is append-only)
    match decode_fields(&text) {
        Ok(back) if back == *e => Ok(text),
        Ok(_) => Err(invalid("event", "does not read back as the same event")),
        Err(err) => Err(err),
    }
}

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn hex_str(v: &Value, field: &str, len: usize) -> Result<String, LedgerError> {
    match v.as_str() {
        Some(s) if lower_hex(s, len) => Ok(s.to_string()),
        _ => Err(invalid(field, "must be lowercase hex of the exact length")),
    }
}

/// A signature as lowercase hex.
pub(crate) fn sig_hex(v: &Value) -> Result<String, LedgerError> {
    match v.as_str() {
        Some(s) if s.len() >= 2 && s.len() <= 8192 && s.len() % 2 == 0 && lower_hex(s, s.len()) => {
            Ok(s.to_string())
        }
        _ => Err(invalid("sig", "must be lowercase hex")),
    }
}

fn opt_hex(v: &Value, field: &str, len: usize) -> Result<Option<String>, LedgerError> {
    if v.is_null() {
        Ok(None)
    } else {
        hex_str(v, field, len).map(Some)
    }
}

pub(crate) fn int(v: &Value, field: &str) -> Result<u64, LedgerError> {
    match v.as_u64() {
        Some(n) if n <= MAX_SAFE_INT => Ok(n),
        _ => Err(invalid(field, "must be an integer from 0 to 2^53-1")),
    }
}

pub(crate) fn token(v: &Value, field: &str) -> Result<String, LedgerError> {
    match v.as_str() {
        Some(s)
            if !s.is_empty()
                && s.len() <= 64
                && s.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-')
                }) =>
        {
            Ok(s.to_string())
        }
        _ => Err(invalid(field, "must be a short token")),
    }
}

pub(crate) fn exact<'a>(
    v: &'a Value,
    field: &str,
    keys: &[&str],
) -> Result<&'a Map<String, Value>, LedgerError> {
    let m = v
        .as_object()
        .ok_or_else(|| invalid(field, "must be an object"))?;
    if m.len() != keys.len() || !keys.iter().all(|k| m.contains_key(*k)) {
        return Err(invalid(field, "unexpected or missing field"));
    }
    Ok(m)
}

pub(crate) fn closed<T>(
    v: &Value,
    field: &str,
    parse: fn(&str) -> Option<T>,
) -> Result<T, LedgerError> {
    v.as_str()
        .and_then(parse)
        .ok_or_else(|| invalid(field, "not in the closed list"))
}

fn closed_opt<T>(
    v: &Value,
    field: &str,
    parse: fn(&str) -> Option<T>,
) -> Result<Option<T>, LedgerError> {
    if v.is_null() {
        Ok(None)
    } else {
        closed(v, field, parse).map(Some)
    }
}

/// Strictly decode an event payload: every field rule of `decode_fields`, and the payload must be the one text the
/// writer gives that event.
pub fn decode_event(payload: &str) -> Result<Event, LedgerError> {
    let ev = decode_fields(payload)?;
    // One event has one payload: the writer's bytes. Whitespace or another key order would give the same signed event
    // a second payload, and so a second leaf hash.
    if canonical_text(&ev) != payload {
        return Err(invalid("payload", "not in canonical form"));
    }
    Ok(ev)
}

/// Every rule of the reader except the canonical form: the writer's backstop reads its own text with this (it calls no
/// writer, so a writer and a reader never call each other).
fn decode_fields(payload: &str) -> Result<Event, LedgerError> {
    if payload.len() > MAX_EVENT_BYTES {
        return Err(LedgerError::Limit("event is too large".into()));
    }
    let v: Value = entropa_witness::strict_json::from_str(payload)
        .map_err(|_| invalid("payload", "not valid JSON or a duplicated key"))?;
    let has_evidence = v.get("evidence").is_some();
    let has_work = v.get("work").is_some();
    let mut keys = vec![
        "v",
        "type",
        "synthetic",
        "kind",
        "tenant",
        "key_id",
        "handle",
        "ts",
        "subject_hash",
        "label",
        "decision",
        "reason",
        "approval_ref",
        "agent",
        "role",
        "attested_by",
        "pubkey_fingerprint",
        "sig",
    ];
    if has_evidence {
        keys.push("evidence");
    }
    if has_work {
        keys.push("work");
    }
    let m = exact(&v, "event", &keys)?;
    if m["v"].as_u64() != Some(1) {
        return Err(invalid("v", "unsupported version"));
    }
    if m["type"].as_str() != Some(EVENT_TYPE) {
        return Err(invalid("type", "unknown event type"));
    }
    if m["synthetic"].as_bool() != Some(true) {
        return Err(invalid("synthetic", "must be true"));
    }
    let agent = if m["agent"].is_null() {
        None
    } else {
        let a = exact(
            &m["agent"],
            "agent",
            &[
                "provider",
                "model_id",
                "input_tokens",
                "output_tokens",
                "cost_micro_usd",
            ],
        )?;
        Some(AgentMeta {
            provider: closed(&a["provider"], "agent.provider", Provider::parse)?,
            model_id: token(&a["model_id"], "agent.model_id")?,
            input_tokens: int(&a["input_tokens"], "agent.input_tokens")?,
            output_tokens: int(&a["output_tokens"], "agent.output_tokens")?,
            cost_micro_usd: int(&a["cost_micro_usd"], "agent.cost_micro_usd")?,
        })
    };
    let evidence = if has_evidence {
        let e = exact(
            &m["evidence"],
            "evidence",
            &["control", "total", "passed", "flagged"],
        )?;
        Some(EvidenceMeta {
            control: closed(&e["control"], "evidence.control", ControlCode::parse)?,
            total: int(&e["total"], "evidence.total")?,
            passed: int(&e["passed"], "evidence.passed")?,
            flagged: int(&e["flagged"], "evidence.flagged")?,
        })
    } else {
        None
    };
    let fields = EventFields {
        kind: closed(&m["kind"], "kind", Kind::parse)?,
        tenant: closed(&m["tenant"], "tenant", Tenant::parse)?,
        key_id: hex_str(&m["key_id"], "key_id", 16)?,
        handle: closed(&m["handle"], "handle", Handle::parse)?,
        ts: int(&m["ts"], "ts")?,
        subject_hash: hex_str(&m["subject_hash"], "subject_hash", 64)?,
        label: closed(&m["label"], "label", LabelCode::parse)?,
        decision: closed(&m["decision"], "decision", Decision::parse)?,
        reason: closed(&m["reason"], "reason", ReasonCode::parse)?,
        approval_ref: opt_hex(&m["approval_ref"], "approval_ref", 64)?,
        agent,
        role: closed_opt(&m["role"], "role", RoleCode::parse)?,
        attested_by: closed_opt(&m["attested_by"], "attested_by", Handle::parse)?,
        pubkey_fingerprint: opt_hex(&m["pubkey_fingerprint"], "pubkey_fingerprint", 16)?,
        evidence,
        work: if has_work {
            Some(decode_work(&m["work"])?)
        } else {
            None
        },
    };
    if (fields.kind == Kind::WorkEvent) != fields.work.is_some() {
        return Err(invalid("work", "work belongs to work events only"));
    }
    if fields.kind.is_evidence() != fields.evidence.is_some() {
        return Err(invalid(
            "evidence",
            "evidence belongs to evidence events only",
        ));
    }
    let directory = fields.kind == Kind::DirectoryActor;
    let extras_ok = if directory {
        fields.role.is_some() && fields.pubkey_fingerprint.is_some() && fields.agent.is_none()
    } else {
        fields.role.is_none() && fields.attested_by.is_none() && fields.pubkey_fingerprint.is_none()
    };
    if !extras_ok {
        return Err(invalid(
            "kind",
            "directory fields belong to directory events only",
        ));
    }
    let sig = sig_hex(&m["sig"])?;
    Ok(Event { fields, sig })
}

/// Decode an event and verify its signature under `pubkey_hex`.
pub fn verify_event(payload: &str, pubkey_hex: &str) -> Result<Event, LedgerError> {
    let ev = decode_event(payload)?;
    let digest = event_digest(&event_canonical_bytes(&ev.fields));
    if entropa_core::verify_hex(pubkey_hex, &digest, &ev.sig) {
        Ok(ev)
    } else {
        Err(LedgerError::Verify(
            "event signature does not verify".into(),
        ))
    }
}
