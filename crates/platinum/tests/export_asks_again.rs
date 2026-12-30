//! An export of a ledger that another program is writing may need a second copy. The witnesses are asked about the copy that is shown:
//! again when the first copy gave nothing to ask with, and once more when the copy shown covers more records than was asked for; a
//! witness that gave no answer is not waited for twice. Between two copies there is a pause, so that a write of another program is over.
//! The step between the copies is held by the pause hook, so nothing here is a
//! race. Fake witnesses on loopback, synthetic keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use axum::body::Body;
use axum::http::{Request, StatusCode};
use entropa_core::Probe;
use entropa_platinum::lease::{Clock, Lease, LeaseConfig, ObjectStore, StoreError};
use entropa_platinum::serve::{router_with_lease, router_with_read_pause};
use entropa_platinum::{init, load_probe_for, Ledger};
use entropa_witness::{statement_canonical_bytes, statement_digest, StatementFields};
use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const DEC: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"run-1","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;

/// The witnesses to ask are named in the environment, so one test at a time.
static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn key(seed: &str) -> Probe {
    Probe::from_signing_key_hex(&seed.repeat(32)).unwrap()
}

/// The answer of the server, which must come within a minute. A request that hangs also holds the runtime of its test at its end, so the
/// whole program is ended, with a message that the test harness does not keep back.
async fn in_time<T>(answer: impl std::future::Future<Output = T>) -> T {
    match tokio::time::timeout(std::time::Duration::from_secs(60), answer).await {
        Ok(v) => v,
        Err(_) => {
            let _ = std::io::stderr().write_all(b"a request was not answered within 60 seconds\n");
            std::process::exit(101)
        }
    }
}

/// What a witness was asked to sign: the size, and how many hashes prove that it extends what the witness saw before.
type Asked = Arc<Mutex<Vec<(u64, usize)>>>;

/// A witness with the key of `seed`. One that is not `up` tells its key and gives no answer to anything else.
fn witness(seed: &'static str, up: bool) -> (String, Asked) {
    witness_that(seed, up, || {})
}

/// The same, and `when_asked` is done before each answer.
fn witness_that(
    seed: &'static str,
    up: bool,
    when_asked: impl Fn() + Send + 'static,
) -> (String, Asked) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let asked = Asked::default();
    let log = asked.clone();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut first = String::new();
            r.read_line(&mut first).unwrap();
            let mut len = 0;
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                if h.trim().is_empty() {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
            }
            let mut body = vec![0u8; len];
            r.read_exact(&mut body).unwrap();
            let out = if first.starts_with("GET /v1/pubkey") {
                key(seed).pubkey_hex()
            } else {
                let q: Value = serde_json::from_slice(&body).unwrap();
                let size = q["checkpoint"]["size"].as_u64().unwrap();
                let proof = q["consistency"].as_array().unwrap().len();
                log.lock().unwrap().push((size, proof));
                when_asked();
                if !up {
                    continue;
                }
                statement(&q, &key(seed))
            };
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
                out.len()
            );
        }
    });
    (url, asked)
}

/// A true statement for the request `q`.
fn statement(q: &Value, key: &Probe) -> String {
    let cp = &q["checkpoint"];
    let canonical = statement_canonical_bytes(&StatementFields {
        log_id: q["log_id"].as_str().unwrap().to_string(),
        size: cp["size"].as_u64().unwrap(),
        root: cp["root"].as_str().unwrap().to_string(),
        log_timestamp: cp["timestamp"].as_u64().unwrap(),
        witness_time: 1_900_000_000,
        previous_size: 0,
        previous_root: entropa_witness::NO_PREVIOUS_ROOT.to_string(),
        witness_pubkey: key.pubkey_hex(),
    });
    let mut v: serde_json::Map<String, Value> = serde_json::from_slice(&canonical).unwrap();
    let sig = key.sign_hex(&statement_digest(&canonical));
    v.insert("sig".into(), Value::String(sig));
    Value::Object(v).to_string()
}

fn node(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("asks-again-{tag}-{}-{nanos}", std::process::id()));
    init(&d).unwrap();
    d
}

/// An export of a ledger with two records. Its first copy finds `first` of the checkpoints file; before that copy is read the file is
/// whole again, so the second copy is sound. Returns the size of every statement in the export, after checking that there were two copies.
async fn export(d: &Path, urls: &[String], first: fn(&str) -> String) -> Vec<u64> {
    std::env::set_var("WITNESS_URLS", urls.join(","));
    let signer = load_probe_for(d, Ledger::Decisions).unwrap().0;
    for _ in 0..2 {
        entropa_platinum::log_with(d, &signer, DEC).unwrap();
    }
    let file = d.join("ledger/checkpoints.log");
    let whole = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, first(&whole)).unwrap();
    let copies = Arc::new(AtomicU32::new(0));
    let seen = copies.clone();
    let no = || Err("no key".to_string());
    let app = router_with_read_pause(
        d.to_path_buf(),
        Ok(Arc::new(signer)),
        no(),
        no(),
        Arc::new(move || {
            if seen.fetch_add(1, Ordering::SeqCst) == 0 {
                std::fs::write(&file, &whole).unwrap();
            }
        }),
    );
    let ask = Request::get("/v1/export").body(Body::empty()).unwrap();
    let r = in_time(app.oneshot(ask)).await.unwrap();
    let status = r.status();
    let b = axum::body::to_bytes(r.into_body(), usize::MAX)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&b).to_string();
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(copies.load(Ordering::SeqCst), 2, "copies");
    let v: Value = serde_json::from_str(&text).unwrap();
    let said = v["witnesses"].as_array().unwrap();
    said.iter().map(|w| w["size"].as_u64().unwrap()).collect()
}

fn no_line(_: &str) -> String {
    String::new()
}
fn half_a_line(whole: &str) -> String {
    whole[..whole.find('\n').unwrap() / 2].to_string()
}
fn one_line(whole: &str) -> String {
    whole[..=whole.find('\n').unwrap()].to_string()
}

#[tokio::test]
async fn ea1_a_first_copy_without_a_whole_checkpoint_asks_nobody_so_the_next_copy_asks() {
    let _one = ONE.lock().await;
    for (tag, first) in [
        ("none", no_line as fn(&str) -> String),
        ("half", half_a_line),
    ] {
        let (url, asked) = witness("c6", true);
        let shown = export(&node(tag), &[url], first).await;
        assert_eq!(shown, [2], "{tag}: the statements in the export");
        assert_eq!(*asked.lock().unwrap(), [(2, 0)], "{tag}: what was asked");
    }
}

#[tokio::test]
async fn ea2_a_copy_that_covers_more_than_was_asked_for_is_asked_about_once_more() {
    let _one = ONE.lock().await;
    let (url, asked) = witness("c6", true);
    let shown = export(&node("short"), &[url], one_line).await;
    assert_eq!(shown.last(), Some(&2), "its own last checkpoint: {shown:?}");
    // the second question proves that the ledger extends what the witness has just signed
    assert_eq!(*asked.lock().unwrap(), [(1, 0), (2, 1)]);
}

#[tokio::test]
async fn ea3_a_witness_that_gave_no_answer_is_not_asked_a_second_time() {
    let _one = ONE.lock().await;
    let (down, not_answered) = witness("d7", false);
    let shown = export(&node("down"), std::slice::from_ref(&down), one_line).await;
    assert!(shown.is_empty(), "{shown:?}");
    assert_eq!(*not_answered.lock().unwrap(), [(1, 0)]);
    // beside one that answers: only that one is asked about the newer copy
    let (up, asked) = witness("c6", true);
    let shown = export(&node("both"), &[down, up], one_line).await;
    assert_eq!(shown.last(), Some(&2), "{shown:?}");
    assert_eq!(*asked.lock().unwrap(), [(1, 0), (2, 1)]);
    assert_eq!(*not_answered.lock().unwrap(), [(1, 0), (1, 0)]);
}

/// The lease is held by another server and is never given up.
struct HeldByAnother;
impl ObjectStore for HeldByAnother {
    fn read(&self, _: &str) -> Result<Option<(Vec<u8>, u64)>, StoreError> {
        Ok(None)
    }
    fn write_if(&self, _: &str, _: &[u8], _: u64) -> Result<u64, StoreError> {
        Err(StoreError::Precondition)
    }
    fn delete_if(&self, _: &str, _: u64) -> Result<(), StoreError> {
        Err(StoreError::Precondition)
    }
}
impl Clock for HeldByAnother {
    fn now(&self) -> u64 {
        1_000
    }
}

/// Without the lease nothing is kept in the live ledger, so only this export knows what the witness has just signed: the second question
/// must still prove that the ledger extends it, or a true witness refuses.
#[tokio::test]
async fn ea4_without_the_lease_the_second_question_still_builds_on_the_first_answer() {
    let _one = ONE.lock().await;
    let d = node("no-lease");
    let signer = load_probe_for(&d, Ledger::Decisions).unwrap().0;
    for _ in 0..2 {
        entropa_platinum::log_with(&d, &signer, DEC).unwrap();
    }
    let file = d.join("ledger/checkpoints.log");
    let whole = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, one_line(&whole)).unwrap();
    // the other program ends its write while the witness is asked about the first copy
    let (url, asked) = witness_that("c6", true, move || std::fs::write(&file, &whole).unwrap());
    std::env::set_var("WITNESS_URLS", url);
    let cfg = LeaseConfig {
        ttl: 30,
        margin: 10,
    };
    let lease = Lease::new(
        Arc::new(HeldByAnother),
        Arc::new(HeldByAnother),
        "lease",
        "me",
        cfg,
    );
    let no = || Err("no key".to_string());
    let app = router_with_lease(
        d.clone(),
        Ok(Arc::new(signer)),
        no(),
        no(),
        Some(Arc::new(lease)),
    );
    let ask = Request::get("/v1/export").body(Body::empty()).unwrap();
    let r = in_time(app.oneshot(ask)).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let b = axum::body::to_bytes(r.into_body(), usize::MAX)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&b).unwrap();
    let said = v["witnesses"].as_array().unwrap();
    assert_eq!(said.last().unwrap()["size"], 2, "its own last checkpoint");
    assert_eq!(*asked.lock().unwrap(), [(1, 0), (2, 1)]);
    assert!(!d.join("ledger/witness-state.json").exists(), "kept live");
}

/// A ledger that another program is writing to: as long as `busy` says so, every copy finds another unusable line where the checkpoints
/// are, and then the file is whole again. The answer to an export of it, how many copies were made, and how long it took. While it
/// runs `meanwhile` gets the server and the count of the copies.
async fn beside_a_write<F: std::future::Future<Output = ()>>(
    d: &Path,
    busy: impl Fn(std::time::Duration) -> bool + Send + Sync + 'static,
    meanwhile: impl FnOnce(axum::Router, Arc<AtomicU32>) -> F,
) -> (StatusCode, Value, u32, std::time::Duration) {
    let signer = load_probe_for(d, Ledger::Decisions).unwrap().0;
    for _ in 0..2 {
        entropa_platinum::log_with(d, &signer, DEC).unwrap();
    }
    let file = d.join("ledger/checkpoints.log");
    let whole = std::fs::read(&file).unwrap();
    std::fs::write(&file, "x\n").unwrap();
    let copies = Arc::new(AtomicU32::new(0));
    let (seen, start) = (copies.clone(), std::time::Instant::now());
    let evidence = load_probe_for(d, Ledger::Evidence).map(|k| Arc::new(k.0) as _);
    let app = router_with_read_pause(
        d.to_path_buf(),
        Ok(Arc::new(signer)),
        evidence.map_err(|e| format!("{e:?}")),
        Err("no key".to_string()),
        Arc::new(move || {
            let n = seen.fetch_add(1, Ordering::SeqCst) + 1;
            if busy(start.elapsed()) {
                std::fs::write(&file, "x\n".repeat(n as usize + 1)).unwrap();
            } else {
                std::fs::write(&file, &whole).unwrap();
            }
        }),
    );
    let ask = Request::get("/v1/export").body(Body::empty()).unwrap();
    let export = async {
        let r = in_time(app.clone().oneshot(ask)).await.unwrap();
        let took = start.elapsed();
        let status = r.status();
        let b = axum::body::to_bytes(r.into_body(), usize::MAX);
        let v = serde_json::from_slice(&b.await.unwrap()).unwrap_or_default();
        (status, v, took)
    };
    let both = async { tokio::join!(export, meanwhile(app.clone(), copies.clone())) };
    let ((status, v, took), ()) = in_time(both).await;
    (status, v, copies.load(Ordering::SeqCst), took)
}
async fn nothing(_: axum::Router, _: Arc<AtomicU32>) {}

#[tokio::test]
async fn ea5_a_write_that_is_over_after_50_ms_ends_in_an_export_with_the_statement() {
    let _one = ONE.lock().await;
    for (i, ms) in [10, 50, 400].into_iter().enumerate() {
        let (url, asked) = witness("c6", true);
        std::env::set_var("WITNESS_URLS", url);
        let d = node(&format!("over-{i}"));
        let (status, v, copies, _) = beside_a_write(&d, move |t| t.as_millis() < ms, nothing).await;
        assert_eq!(status, StatusCode::OK, "{ms} ms, {copies} copies");
        assert_eq!(v["witnesses"][0]["size"], 2, "{ms} ms: its own checkpoint");
        assert_eq!(*asked.lock().unwrap(), [(2, 0)], "{ms} ms");
    }
}

/// Refused in the end, after about 5 seconds and a dozen copies at most. A busy machine gets three tries for the time and
/// for the nine copies at least.
#[tokio::test]
async fn ea6_a_write_that_never_ends_is_refused_after_five_seconds() {
    let _one = ONE.lock().await;
    std::env::set_var("WITNESS_URLS", "");
    let mut slow = Vec::new();
    for i in 0..3 {
        let d = node(&format!("never-{i}"));
        let (status, _, copies, took) = beside_a_write(&d, |_| true, nothing).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(took.as_secs() >= 4, "given up after {took:?}");
        assert!(copies <= 12, "{copies} copies");
        if took.as_secs() < 7 && copies >= 9 {
            return;
        }
        slow.push((copies, took));
    }
    panic!("{slow:?}");
}

/// The pause holds up nobody: this test has one thread for all requests, and a write to another ledger of the same server, which takes
/// the same writer lock, is answered in the last and longest pause (2.4 seconds), not at its end. A busy machine gets three tries.
#[tokio::test]
async fn ea7_another_request_is_served_while_an_export_waits_for_a_write_to_end() {
    const EV: &str = r#"{"kind":"evidence.control_check","label":"rls_test","decision":"allow","reason":"check_passed","control":"hipaa_164_312_a1","total":25,"passed":25,"flagged":0,"detail":"no rows","run_id":"run-1"}"#;
    let _one = ONE.lock().await;
    std::env::set_var("WITNESS_URLS", "");
    let mut before_the_end = Vec::new();
    for i in 0..3 {
        let d = node(&format!("meanwhile-{i}"));
        let answered = Arc::new(Mutex::new(None));
        let at = answered.clone();
        let (status, _, copies, _) = beside_a_write(
            &d,
            |_| true,
            |app, copies| async move {
                let start = std::time::Instant::now();
                while copies.load(Ordering::SeqCst) < 10 {
                    // a machine too slow for 10 copies has shown nothing in this try
                    if start.elapsed().as_secs() >= 10 {
                        return;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                let health = Request::get("/healthz").body(Body::empty()).unwrap();
                let r = app.clone().oneshot(health).await.unwrap();
                assert_eq!(r.status(), StatusCode::OK);
                let write = Request::post("/v1/evidence").body(Body::from(EV)).unwrap();
                assert_eq!(app.oneshot(write).await.unwrap().status(), StatusCode::OK);
                *at.lock().unwrap() = Some(std::time::Instant::now());
            },
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(copies <= 12, "{copies} copies");
        let before = answered.lock().unwrap().map(|t| t.elapsed());
        if copies == 11 && before.is_some_and(|t| t.as_secs() >= 1) {
            return;
        }
        before_the_end.push((copies, before));
    }
    panic!("no try with 11 copies and an answer 1 s before the end: {before_the_end:?}");
}

/// A write in which nothing moves for a moment is waited for too: the first copy finds a line that is none, and the right one comes 50 ms after it. A
/// busy machine gets three tries.
#[tokio::test]
async fn ea8_a_write_that_stands_still_for_a_moment_is_waited_for() {
    let _one = ONE.lock().await;
    let (url, _) = witness("c6", true);
    std::env::set_var("WITNESS_URLS", url);
    let mut said = Vec::new();
    for i in 0..3 {
        let d = node(&format!("still-{i}"));
        let signer = load_probe_for(&d, Ledger::Decisions).unwrap().0;
        entropa_platinum::log_with(&d, &signer, DEC).unwrap();
        let file = d.join("ledger/checkpoints.log");
        let whole = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, "x\n").unwrap();
        let rest = Mutex::new(Some((file, whole)));
        let no = || Err("no key".to_string());
        let app = router_with_read_pause(
            d,
            Ok(Arc::new(signer)),
            no(),
            no(),
            Arc::new(move || {
                if let Some((file, whole)) = rest.lock().unwrap().take() {
                    std::thread::spawn(move || {
                        std::thread::sleep(std::time::Duration::from_millis(50));
                        std::fs::write(&file, &whole).unwrap();
                    });
                }
            }),
        );
        let ask = Request::get("/v1/export").body(Body::empty()).unwrap();
        let status = in_time(app.oneshot(ask)).await.unwrap().status();
        if status == StatusCode::OK {
            return;
        }
        said.push(status);
    }
    panic!("{said:?}");
}
