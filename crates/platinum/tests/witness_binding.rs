//! A witness statement is kept only when it is for the checkpoint the node sent: its log id, size and root must be the ones
//! sent. A statement signed by the right witness key but for another size (older or newer), another root or another log is
//! refused and nothing is kept. Fake witnesses on loopback, synthetic keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_platinum::{init, log_with, sync_witnesses};
use entropa_witness::{statement_canonical_bytes, statement_digest, StatementFields};
use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};

const DEC: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"run-N","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;

/// Makes every temporary directory name of this process unique, also for two calls in one clock tick.
static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn tmp(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "wb-{name}-{}-{nanos}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ))
}

fn witness_key() -> Probe {
    Probe::from_signing_key_hex(&"c5".repeat(32)).unwrap()
}

/// A statement signed by the witness key for exactly `f`.
fn signed(f: &StatementFields) -> String {
    let canonical = statement_canonical_bytes(f);
    let sig = witness_key().sign_hex(&statement_digest(&canonical));
    let mut v: serde_json::Map<String, Value> = serde_json::from_slice(&canonical).unwrap();
    v.insert("sig".into(), Value::String(sig));
    Value::Object(v).to_string()
}

/// The fields a faithful witness would sign for the cosign request `req`.
fn faithful(req: &Value) -> StatementFields {
    let cp = &req["checkpoint"];
    StatementFields {
        log_id: req["log_id"].as_str().unwrap().to_string(),
        size: cp["size"].as_u64().unwrap(),
        root: cp["root"].as_str().unwrap().to_string(),
        log_timestamp: cp["timestamp"].as_u64().unwrap(),
        witness_time: 1_900_000_000,
        previous_size: 0,
        previous_root: entropa_witness::NO_PREVIOUS_ROOT.to_string(),
        witness_pubkey: witness_key().pubkey_hex(),
    }
}

/// A witness on loopback that answers /v1/pubkey with its key and each cosign request with `reply(request)`.
fn fake_witness(reply: fn(&Value) -> String) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut first = String::new();
            r.read_line(&mut first).unwrap();
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                if h == "\r\n" || h.is_empty() {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
            }
            let mut body = vec![0u8; len];
            r.read_exact(&mut body).unwrap();
            let out = if first.starts_with("GET /v1/pubkey") {
                witness_key().pubkey_hex()
            } else {
                reply(&serde_json::from_slice(&body).unwrap())
            };
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
                out.len()
            );
        }
    });
    format!("http://127.0.0.1:{port}")
}

/// A node with three decisions, synced once to the witness at `url`.
fn synced(tag: &str, url: &str) -> (PathBuf, Vec<Result<(), String>>) {
    let d = tmp(tag);
    init(&d).unwrap();
    let signer = Probe::from_signing_key_hex(&"7f".repeat(32)).unwrap();
    for i in 0..3 {
        log_with(&d, &signer, &DEC.replace("run-N", &format!("run-{i}"))).unwrap();
    }
    let r = sync_witnesses(&d, "ledger", &[url.to_string()]);
    (d, r)
}

fn kept(d: &Path) -> (String, String) {
    let l = d.join("ledger");
    (
        std::fs::read_to_string(l.join("witness-statements.jsonl")).unwrap_or_default(),
        std::fs::read_to_string(l.join("witness-state.json")).unwrap_or_default(),
    )
}

#[test]
fn wb0_a_statement_for_the_checkpoint_sent_is_kept() {
    let (d, r) = synced("wb0", &fake_witness(|q| signed(&faithful(q))));
    assert!(r[0].is_ok(), "{r:?}");
    let (lines, state) = kept(&d);
    assert_eq!(lines.lines().count(), 1, "{lines}");
    assert!(state.contains("\"size\":3"), "{state}");
}

fn refused(tag: &str, reply: fn(&Value) -> String) {
    let (d, r) = synced(tag, &fake_witness(reply));
    assert!(
        r[0].is_err(),
        "{tag}: a statement for another checkpoint was accepted"
    );
    let (lines, state) = kept(&d);
    assert!(
        lines.is_empty(),
        "{tag}: a statement for another checkpoint was kept: {lines}"
    );
    assert!(
        !state.contains("\"size\":"),
        "{tag}: the witness state moved: {state}"
    );
}

#[test]
fn wb1_a_validly_signed_statement_for_an_older_size_is_refused_and_nothing_is_kept() {
    refused("wb1", |q| {
        let mut f = faithful(q);
        f.size -= 1;
        signed(&f)
    });
}

#[test]
fn wb2_a_validly_signed_statement_for_a_newer_size_is_refused_and_nothing_is_kept() {
    refused("wb2", |q| {
        let mut f = faithful(q);
        f.size += 1;
        signed(&f)
    });
}

#[test]
fn wb3_a_validly_signed_statement_for_another_root_is_refused_and_nothing_is_kept() {
    refused("wb3", |q| {
        let mut f = faithful(q);
        f.root = "ab".repeat(32);
        signed(&f)
    });
}

#[test]
fn wb4_a_validly_signed_statement_for_another_log_is_refused_and_nothing_is_kept() {
    refused("wb4", |q| {
        let mut f = faithful(q);
        f.log_id = "cd".repeat(32);
        signed(&f)
    });
}
