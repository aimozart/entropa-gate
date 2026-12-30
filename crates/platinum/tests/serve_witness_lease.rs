//! An export asks the witnesses and keeps their statements; a server that does not hold the writer lease keeps them only in
//! the export's copy, never in the live ledger (another server may be writing it). Fake witness on loopback, in-memory lease
//! store, hand-moved clock, synthetic keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use axum::body::Body;
use axum::http::{Request, StatusCode};
use entropa_core::Probe;
use entropa_platinum::lease::{Clock, Lease, LeaseConfig, ObjectStore, StoreError};
use entropa_platinum::serve::router_with_lease;
use entropa_platinum::{init, load_probe_for, Ledger, SharedSigner};
use entropa_witness::{statement_canonical_bytes, statement_digest, StatementFields};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const DEC: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"run-1","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;
const NAME: &str = "ledger/writer-lease";
const CFG: LeaseConfig = LeaseConfig {
    ttl: 30,
    margin: 10,
};

#[derive(Default)]
struct FakeStore {
    objects: Mutex<HashMap<String, (Vec<u8>, u64)>>,
    next: AtomicU64,
}

impl ObjectStore for FakeStore {
    fn read(&self, name: &str) -> Result<Option<(Vec<u8>, u64)>, StoreError> {
        Ok(self.objects.lock().unwrap().get(name).cloned())
    }
    fn write_if(&self, name: &str, body: &[u8], if_generation: u64) -> Result<u64, StoreError> {
        let mut o = self.objects.lock().unwrap();
        if o.get(name).map_or(0, |(_, g)| *g) != if_generation {
            return Err(StoreError::Precondition);
        }
        let g = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        o.insert(name.to_string(), (body.to_vec(), g));
        Ok(g)
    }
    fn delete_if(&self, name: &str, if_generation: u64) -> Result<(), StoreError> {
        let mut o = self.objects.lock().unwrap();
        match o.get(name) {
            Some((_, g)) if *g == if_generation => {
                o.remove(name);
                Ok(())
            }
            _ => Err(StoreError::Precondition),
        }
    }
}

struct HandClock(AtomicU64);
impl Clock for HandClock {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
fn node(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "serve-witness-lease-{tag}-{}-{nanos}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    init(&d).unwrap();
    d
}

fn witness_key() -> Probe {
    Probe::from_signing_key_hex(&"c6".repeat(32)).unwrap()
}

/// A faithful statement for the cosign request `req`, signed by the witness key.
fn faithful(req: &Value) -> String {
    let cp = &req["checkpoint"];
    let f = StatementFields {
        log_id: req["log_id"].as_str().unwrap().to_string(),
        size: cp["size"].as_u64().unwrap(),
        root: cp["root"].as_str().unwrap().to_string(),
        log_timestamp: cp["timestamp"].as_u64().unwrap(),
        witness_time: 1_900_000_000,
        previous_size: 0,
        previous_root: entropa_witness::NO_PREVIOUS_ROOT.to_string(),
        witness_pubkey: witness_key().pubkey_hex(),
    };
    let canonical = statement_canonical_bytes(&f);
    let sig = witness_key().sign_hex(&statement_digest(&canonical));
    let mut v: serde_json::Map<String, Value> = serde_json::from_slice(&canonical).unwrap();
    v.insert("sig".into(), Value::String(sig));
    Value::Object(v).to_string()
}

/// A witness that answers its key and each cosign request faithfully, at once.
fn witness() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = s;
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
                    faithful(&serde_json::from_slice(&body).unwrap())
                };
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
                    out.len()
                );
            });
        }
    });
    format!("http://127.0.0.1:{port}")
}

async fn call(app: &axum::Router, method: &str, path: &str, body: &str) -> (StatusCode, String) {
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let s = r.status();
    let b = axum::body::to_bytes(r.into_body(), usize::MAX)
        .await
        .unwrap();
    (s, String::from_utf8_lossy(&b).to_string())
}

/// One decision written while this server holds the lease; then, when `lose`, another holder takes the lease; then an
/// export. Returns the node directory and the export's answer.
async fn export_after(tag: &str, lose: bool) -> (PathBuf, StatusCode, String) {
    std::env::set_var("WITNESS_URLS", witness());
    let d = node(tag);
    let store = Arc::new(FakeStore::default());
    let clock = Arc::new(HandClock(AtomicU64::new(1_000)));
    let mine = Arc::new(Lease::new(store.clone(), clock.clone(), NAME, "me", CFG));
    assert!(mine.try_acquire().unwrap());
    let key: SharedSigner = Arc::new(load_probe_for(&d, Ledger::Decisions).unwrap().0);
    let app = router_with_lease(
        d.clone(),
        Ok(key),
        Err("no key".into()),
        Err("no key".into()),
        Some(mine),
    );
    let (s, b) = call(&app, "POST", "/v1/decision", DEC).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    if lose {
        clock.0.store(1_031, Ordering::SeqCst);
        let other = Lease::new(store.clone(), clock.clone(), NAME, "other", CFG);
        assert!(other.try_acquire().unwrap());
    }
    let (s, b) = call(&app, "GET", "/v1/export", "").await;
    (d, s, b)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sw1_without_the_lease_an_export_keeps_witness_statements_out_of_the_live_ledger() {
    let (d, s, b) = export_after("sw1", true).await;
    assert_eq!(
        s,
        StatusCode::OK,
        "reads still answer without the lease: {b}"
    );
    for f in ["witness-state.json", "witness-statements.jsonl"] {
        assert!(
            !d.join("ledger").join(f).exists(),
            "{f} was written in the live ledger without the lease"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sw2_with_the_lease_an_export_keeps_witness_statements_in_the_live_ledger() {
    let (d, s, b) = export_after("sw2", false).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(d.join("ledger/witness-statements.jsonl").exists(), "{b}");
    let v: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(v["witnesses"].as_array().map(Vec::len), Some(1), "{b}");
}

/// Another program is in the middle of a write again and again, so an export often needs a second copy: after a copy that could not be
/// made, and after one without its last checkpoint. Whichever copy is shown carries the statement of the witness that was asked.
// Unix only: makes a link
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sw3_an_export_that_copies_again_still_carries_what_the_witness_said() {
    std::env::set_var("WITNESS_URLS", witness());
    let d = node("sw3");
    let store = Arc::new(FakeStore::default());
    let clock = Arc::new(HandClock(AtomicU64::new(1_000)));
    // never the writer: what the witness says is kept in the copy only
    let mine = Arc::new(Lease::new(store, clock, NAME, "me", CFG));
    let key = load_probe_for(&d, Ledger::Decisions).unwrap().0;
    for _ in 0..2 {
        entropa_platinum::log_with(&d, &key, DEC).unwrap();
    }
    let no = || Err("no key".to_string());
    let app = router_with_lease(d.clone(), Ok(Arc::new(key)), no(), no(), Some(mine));
    let stop = Arc::new(AtomicU64::new(0));
    let (dir, s) = (d.join("ledger"), stop.clone());
    let other = std::thread::spawn(move || {
        let (file, link) = (dir.join("checkpoints.log"), dir.join("in-the-way"));
        let whole = std::fs::read(&file).unwrap();
        let first = whole.iter().position(|b| *b == b'\n').unwrap() + 1;
        let wait = || std::thread::sleep(std::time::Duration::from_millis(3));
        while s.load(Ordering::SeqCst) == 0 {
            std::os::unix::fs::symlink("nowhere", &link).unwrap();
            std::fs::write(&file, &whole[..first]).unwrap();
            wait();
            std::fs::remove_file(&link).unwrap();
            wait();
            std::fs::write(&file, &whole).unwrap();
            wait();
        }
    });
    // 40 calls, and on a machine on which fewer than 5 of them gave an export, more, for a minute at most
    let start = std::time::Instant::now();
    let (mut shown, mut without, mut calls) = (0, 0, 0);
    while (calls < 40 || shown < 5) && start.elapsed().as_secs() < 60 {
        calls += 1;
        let (s, b) = call(&app, "GET", "/v1/export", "").await;
        if s == StatusCode::OK {
            let v: Value = serde_json::from_str(&b).unwrap();
            shown += 1;
            without += usize::from(v["witnesses"].as_array().unwrap().is_empty());
        }
    }
    stop.store(1, Ordering::SeqCst);
    other.join().unwrap();
    assert!(shown >= 5, "only {shown} exports were made");
    assert_eq!(without, 0, "of {shown}");
}
