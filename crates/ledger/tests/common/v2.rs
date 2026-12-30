//! Version 2 records for tests, put together as plain JSON, not through the types or the writer under test.
//! Synthetic data, test keys.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::anchor::{sign_v2, AnyCheckpoint};
use entropa_core::transparency_log::{encode_record, TransparencyLog};
use entropa_core::Probe;
use entropa_ledger::{
    encode_event, platinum_fields, sign_event, work_fields, AgentMeta, Decision, EventFields,
    FileStore, Handle, LabelCode, LedgerStore, PlatinumDecision, Provider, ReasonCode, Severity,
    WorkCode, WorkMeta,
};
use serde_json::{json, Value};
use std::io::Write;
use std::path::Path;

pub const TS: u64 = 1_800_000_000;

/// The canonical text: keys sorted at every level, no whitespace.
pub fn text(v: &Value) -> String {
    fn sorted(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let mut keys: Vec<&String> = m.keys().collect();
                keys.sort();
                let pairs = keys.into_iter().map(|k| (k.clone(), sorted(&m[k])));
                Value::Object(pairs.collect())
            }
            Value::Array(a) => Value::Array(a.iter().map(sorted).collect()),
            other => other.clone(),
        }
    }
    sorted(v).to_string()
}
/// `fields` with the four fields every version 2 event has.
pub fn event(k: &Probe, kind: &str, mut fields: Value) -> Value {
    let id = entropa_approvals::key_id(&k.pubkey_hex());
    for (f, v) in [
        ("v", json!(2)),
        ("type", json!("entropa.event")),
        ("kind", json!(kind)),
        ("key_id", json!(id)),
        ("ts", json!(TS)),
    ] {
        fields[f] = v;
    }
    fields
}
/// The payload: `fields` with the signature of `k`.
pub fn signed(k: &Probe, mut fields: Value) -> String {
    let digest = entropa_ledger::event_digest_v2(text(&fields).as_bytes());
    fields["sig"] = json!(k.sign_hex(&digest));
    text(&fields)
}
/// The record of a signed event, under the outer label its kind has.
pub fn record(k: &Probe, fields: &Value) -> Vec<u8> {
    let kind = fields["kind"].as_str().unwrap();
    encode_record(&signed(k, fields.clone()), Some(kind)).unwrap()
}
pub fn names(k: &Probe, ledger: &str, tenant: Option<&str>, synthetic: bool) -> Value {
    let f = json!({"ledger": ledger, "tenant": tenant, "handle": null, "synthetic": synthetic, "tenant_text": null, "handle_text": null});
    event(k, "owner.names", f)
}
pub fn word(k: &Probe, list: &str, word: &str, text: Option<&str>) -> Value {
    event(
        k,
        "owner.word",
        json!({"list": list, "word": word, "text": text}),
    )
}
/// A decision under the names `tenant` (no handle) and `synthetic`; `n` makes it another one.
pub fn decision(k: &Probe, n: u64, tenant: Option<&str>, synthetic: bool, label: &str) -> Value {
    let agent = json!({"provider": "openai", "model_id": "m-1", "input_tokens": n, "output_tokens": 1, "cost_micro_usd": 1});
    let f = json!({"tenant": tenant, "handle": null, "synthetic": synthetic, "subject_hash": format!("{n:064x}"), "label": label,
        "decision": "allow", "reason": "user_request", "agent": agent});
    event(k, "platinum.decision", f)
}
/// The work block of [`work`], as version 1 writes it.
pub fn meta(n: u64) -> WorkMeta {
    WorkMeta {
        event: WorkCode::Finding,
        subject: "bot-1".into(),
        token_id: "a".repeat(32),
        id: Some(format!("f-{n}")),
        commit: None,
        other_commit: None,
        sha256: None,
        other_sha256: None,
        pr: None,
        counts: vec![],
        severity: Some(Severity::Low),
    }
}
/// Adds these lines to the files of the ledger in `dir`, whatever they are: no store takes a version 2 record without its rules.
pub fn write(dir: &Path, records: &[Vec<u8>], checkpoints: &[String]) {
    let add = |file: &str, lines: Vec<String>| {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(dir.join(file))
            .unwrap();
        for l in lines {
            f.write_all(format!("{l}\n").as_bytes()).unwrap();
        }
    };
    let hex = |r: &Vec<u8>| r.iter().map(|b| format!("{b:02x}")).collect();
    add("records.log", records.iter().map(hex).collect());
    add("checkpoints.log", checkpoints.to_vec());
}
/// A ledger in `dir` with `records` under one checkpoint of `k`, whatever they are: no rule is asked.
pub fn put(dir: &Path, k: &Probe, records: &[Vec<u8>]) {
    drop(FileStore::open(dir).unwrap());
    let mut log = TransparencyLog::new();
    for r in records {
        log.append(r);
    }
    let cp = serde_json::to_string(&log.checkpoint(k, TS)).unwrap();
    write(dir, records, &[cp]);
}
/// Adds `record` to the ledger in `dir` under a version 2 checkpoint of `k`, whatever it is: no rule is asked, and neither the header
/// nor the lock of a switched ledger is made.
pub fn add(dir: &Path, k: &Probe, record: &[u8]) {
    drop(FileStore::open(dir).unwrap());
    write(dir, &[record.to_vec()], &[]);
    cover(dir, k);
}
/// Puts a version 2 checkpoint of `k` over every record of the ledger in `dir`.
pub fn cover(dir: &Path, k: &Probe) {
    let s = FileStore::open_read_only(dir).unwrap();
    let mut log = TransparencyLog::new();
    for i in 0..s.len() {
        log.append(&s.record(i).unwrap());
    }
    let (counter, prev) = match s.any_checkpoints().last() {
        Some(AnyCheckpoint::V2(c)) => (c.counter + 1, c.chain_digest()),
        _ => (1, [0; 32]),
    };
    let root = log.checkpoint(k, TS).root;
    let cp = sign_v2(k, counter, &prev, &root, s.len(), TS + s.len() as u64).unwrap();
    write(dir, &[], &[serde_json::to_string(&cp).unwrap()]);
}
/// A version 1 decision by `k`.
pub fn old_decision(k: &Probe, n: u64) -> Vec<u8> {
    let run = n.to_string();
    let model = AgentMeta {
        provider: Provider::Vertex,
        model_id: "m".into(),
        input_tokens: 1,
        output_tokens: 1,
        cost_micro_usd: 1,
    };
    let d = PlatinumDecision {
        label: LabelCode::NlQuery,
        decision: Decision::Allow,
        reason: ReasonCode::GuardPassed,
        input: "q",
        output: "a",
        run_id: &run,
        model,
        ts: TS,
        key_id: entropa_approvals::key_id(&k.pubkey_hex()),
    };
    old(k, &platinum_fields(&d).unwrap())
}
/// A version 1 work record by `k`: the event of [`work`] with the same `n`.
pub fn old_work(k: &Probe, n: u64, writer: Handle) -> Vec<u8> {
    let id = entropa_approvals::key_id(&k.pubkey_hex());
    old(k, &work_fields(meta(n), writer, &id, TS).unwrap())
}
fn old(k: &Probe, f: &EventFields) -> Vec<u8> {
    let text = encode_event(&sign_event(k, f).unwrap()).unwrap();
    encode_record(&text, Some(f.kind.as_str())).unwrap()
}
/// A finding by `actor`, with the subject hash its work block gives.
pub fn work(k: &Probe, n: u64, tenant: Option<&str>, synthetic: bool, actor: &str) -> Value {
    let block = json!({"event": "finding", "subject": "bot-1", "token_id": "a".repeat(32), "id": format!("f-{n}"), "commit": null,
        "other_commit": null, "sha256": null, "other_sha256": null, "pr": null, "counts": [], "severity": "low"});
    // version 1 gives the same work block the same subject hash
    let subject = work_fields(meta(n), Handle::BuilderAgent, &"0".repeat(16), TS)
        .unwrap()
        .subject_hash;
    let f = json!({"tenant": tenant, "handle": null, "synthetic": synthetic, "subject_hash": subject,
        "label": "code_change", "decision": "info", "reason": "none", "agent": null, "actor": actor, "work": block});
    event(k, "work.event", f)
}
