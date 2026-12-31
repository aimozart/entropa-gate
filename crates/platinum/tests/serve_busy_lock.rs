//! A write of the server that meets the ledger's lock held by another program (a command on the same node) asks again for up to 5 seconds.
//! After that it is answered 503 with Retry-After and nothing was written or signed. The time runs once for all requests that meet the same
//! held lock, not once for each. Synthetic keys only, no network.
#![cfg(unix)] // makes a node key file, and key files are refused off Unix
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use entropa_core::{CheckpointSigner, Probe, SignError};
use entropa_platinum::lease::{Clock, Lease, LeaseConfig, ObjectStore, StoreError};
use entropa_platinum::serve::{router_with, router_with_lease};
use entropa_platinum::{init, load_probe_for, Ledger};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};
use tower::ServiceExt;

const BUSY: &str = "another program is writing this ledger";

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// A signer that counts its signatures.
struct Counting(Probe, Arc<AtomicUsize>);
impl CheckpointSigner for Counting {
    fn algorithm(&self) -> &'static str {
        "ML-DSA-65"
    }
    fn pubkey_hex(&self) -> String {
        self.0.pubkey_hex()
    }
    fn try_sign_hex(&self, msg: &[u8]) -> Result<String, SignError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        Ok(self.0.sign_hex(msg))
    }
}

fn decision(i: usize, label: &str) -> String {
    format!(
        r#"{{"label":"{label}","decision":"allow","reason":"guard_passed","input":"q{i}","output":"a","run_id":"run-{i}","provider":"vertex","model_id":"m-1","input_tokens":{i},"output_tokens":1,"cost_micro_usd":1}}"#
    )
}
const EVIDENCE: &str = r#"{"kind":"evidence.control_check","label":"rls_test","decision":"allow","reason":"check_passed","control":"hipaa_164_312_a1","total":25,"passed":25,"flagged":0,"detail":"synthetic","run_id":"run-rls-1"}"#;

/// A node with one record, its server, and the number of signatures the server asked for.
struct Node {
    dir: PathBuf,
    app: Router,
    signed: Arc<AtomicUsize>,
}
impl Node {
    async fn new(tag: &str, version_2: bool) -> Node {
        let of_this_call = &Probe::spawn().pubkey_hex()[..16];
        let dir =
            PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("busy-{tag}-{of_this_call}"));
        init(&dir).unwrap();
        if version_2 {
            let o = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-platinum"))
                .args(["names", dir.to_str().unwrap(), "--no-tenant", "--no-handle"])
                .args(["--synthetic", "no", "--auditors-read-v2"])
                .env_remove("PLATINUM_LEASE_BUCKET")
                .output()
                .unwrap();
            assert!(o.status.success(), "{o:?}");
        }
        let signed = Arc::new(AtomicUsize::new(0));
        let key = load_probe_for(&dir, Ledger::Decisions).unwrap().0;
        let no = || Err("no key".to_string());
        let app = router_with(
            dir.clone(),
            Ok(Arc::new(Counting(key, signed.clone()))),
            Ok(Arc::new(load_probe_for(&dir, Ledger::Decisions).unwrap().0)),
            no(),
        );
        let n = Node { dir, app, signed };
        let first = n.give(0).await;
        assert_eq!(first.0, StatusCode::OK, "{first:?}");
        n
    }
    /// Status, Retry-After and text of one write.
    async fn give(&self, i: usize) -> (StatusCode, Option<String>, String) {
        self.post("/v1/decision", decision(i, "nl_query")).await
    }
    async fn post(&self, path: &str, body: String) -> (StatusCode, Option<String>, String) {
        let ask = Request::post(path)
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let r = self.app.clone().oneshot(ask).await.unwrap();
        let status = r.status();
        let after = r.headers().get("retry-after");
        let after = after.map(|v| v.to_str().unwrap().to_string());
        let b = axum::body::to_bytes(r.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, after, String::from_utf8_lossy(&b).to_string())
    }
    fn files(&self) -> [Vec<u8>; 2] {
        ["records.log", "checkpoints.log"]
            .map(|f| std::fs::read(self.dir.join("ledger").join(f)).unwrap())
    }
    fn records(&self) -> usize {
        self.files()[0].iter().filter(|b| **b == b'\n').count()
    }
}
/// The lock as another program holds it: on the file, or on the one in the folder of a version 2 ledger.
fn hold(dir: &Path) -> std::fs::File {
    let at = dir.join("ledger").join(".lock");
    let at = if at.is_dir() {
        let inside: Vec<_> = std::fs::read_dir(&at)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_file())
            .collect();
        assert_eq!(inside.len(), 1, "{inside:?}");
        inside[0].clone()
    } else {
        at
    };
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(at)
        .unwrap();
    f.try_lock().unwrap();
    f
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bl1_a_lock_that_is_given_up_in_time_costs_the_caller_only_the_wait() {
    for version_2 in [false, true] {
        let n = Node::new("short", version_2).await;
        let (before, signed) = (n.records(), n.signed.load(Ordering::SeqCst));
        let held = hold(&n.dir);
        std::thread::spawn(move || {
            std::thread::sleep(ms(1_000));
            drop(held);
        });
        let r = n.give(1).await;
        assert_eq!(r.0, StatusCode::OK, "version 2 {version_2}: {r:?}");
        assert_eq!(n.records(), before + 1);
        // the event and its checkpoint, once
        assert_eq!(n.signed.load(Ordering::SeqCst), signed + 2);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bl2_a_lock_that_stays_held_is_503_and_nothing_was_written_or_signed() {
    for version_2 in [false, true] {
        let n = Node::new("stays", version_2).await;
        let (before, signed) = (n.files(), n.signed.load(Ordering::SeqCst));
        let _held = hold(&n.dir);
        let start = Instant::now();
        let (status, after, text) = n.give(1).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{text}");
        assert_eq!(after.as_deref(), Some("1"), "{text}");
        assert!(text.contains(BUSY), "{text}");
        let took = start.elapsed();
        assert!(took >= ms(4_500) && took < ms(20_000), "{took:?}");
        assert!(n.files() == before);
        assert_eq!(n.signed.load(Ordering::SeqCst), signed);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bl3_twenty_requests_under_one_held_lock_wait_once_together() {
    let n = Arc::new(Node::new("many", false).await);
    let held = hold(&n.dir);
    let start = Instant::now();
    let all: Vec<_> = (1..=20)
        .map(|i| {
            let n = n.clone();
            tokio::spawn(async move { n.give(i).await })
        })
        .collect();
    for one in all {
        let r = one.await.unwrap();
        assert_eq!(r.0, StatusCode::SERVICE_UNAVAILABLE, "{r:?}");
    }
    // one wait of 5 seconds; twenty of them would be 100
    assert!(start.elapsed() < ms(20_000), "{:?}", start.elapsed());
    assert_eq!(n.records(), 1);
    drop(held);
    assert_eq!(n.give(21).await.0, StatusCode::OK);
}

/// Polls `f` once: a request goes as far as it can without waiting, which is into the queue for the writer.
async fn begin<F: Future>(f: &mut Pin<Box<F>>) {
    std::future::poll_fn(|cx| {
        assert!(f.as_mut().poll(cx).is_pending(), "answered too soon");
        Poll::Ready(())
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bl4_requests_that_waited_are_all_written_in_the_order_they_came() {
    let n = Node::new("queue", false).await;
    let held = hold(&n.dir);
    let mut all: Vec<_> = (1..=10).map(|i| Box::pin(n.give(i))).collect();
    for one in &mut all {
        begin(one).await;
    }
    std::thread::spawn(move || {
        std::thread::sleep(ms(1_000));
        drop(held);
    });
    for (i, one) in all.into_iter().enumerate() {
        let r = one.await;
        assert_eq!(r.0, StatusCode::OK, "{r:?}");
        let v: serde_json::Value = serde_json::from_str(&r.2).unwrap();
        assert_eq!(v["index"], i + 1, "{}", r.2);
    }
    assert_eq!(n.records(), 11);
}

/// Nobody asked for a while: the next request that meets a held lock gets a wait of its own, not the end of an old one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bl5_after_a_quiet_time_the_wait_begins_anew() {
    let n = Node::new("anew", false).await;
    let held = hold(&n.dir);
    assert_eq!(n.give(1).await.0, StatusCode::SERVICE_UNAVAILABLE);
    // at once: the same held lock, no second wait
    let start = Instant::now();
    assert_eq!(n.give(2).await.0, StatusCode::SERVICE_UNAVAILABLE);
    assert!(start.elapsed() < ms(2_500), "{:?}", start.elapsed());
    tokio::time::sleep(ms(2_000)).await;
    std::thread::spawn(move || {
        std::thread::sleep(ms(1_000));
        drop(held);
    });
    let r = n.give(3).await;
    assert_eq!(r.0, StatusCode::OK, "{r:?}");
}

/// A write that went through ends the wait: when the lock is held again at once, the next one has the whole time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bl15_a_write_that_went_through_ends_the_count() {
    let n = Node::new("count", false).await;
    for i in 1..=2 {
        let held = hold(&n.dir);
        std::thread::spawn(move || {
            std::thread::sleep(ms(3_500));
            drop(held);
        });
        let r = n.give(i).await;
        assert_eq!(r.0, StatusCode::OK, "{i}: {r:?}");
    }
}

/// Something else than a held lock is no reason to wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bl6_a_ledger_that_does_not_open_for_another_reason_is_500_at_once() {
    let n = Node::new("other", false).await;
    let cps = n.dir.join("ledger").join("checkpoints.log");
    std::fs::write(&cps, "no checkpoint\n").unwrap();
    let start = Instant::now();
    let r = n.give(1).await;
    assert_eq!(r.0, StatusCode::INTERNAL_SERVER_ERROR, "{r:?}");
    assert_eq!(r.1, None);
    assert!(!r.2.contains(BUSY), "{r:?}");
    assert!(start.elapsed() < ms(4_000), "{:?}", start.elapsed());
}

/// One lease object in memory, and a clock that is moved by hand.
#[derive(Default)]
struct Shelf(Mutex<Option<(Vec<u8>, u64)>>);
impl ObjectStore for Shelf {
    fn read(&self, _: &str) -> Result<Option<(Vec<u8>, u64)>, StoreError> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn write_if(&self, _: &str, body: &[u8], if_generation: u64) -> Result<u64, StoreError> {
        let mut o = self.0.lock().unwrap();
        let there = o.as_ref().map_or(0, |(_, g)| *g);
        if there != if_generation {
            return Err(StoreError::Precondition);
        }
        *o = Some((body.to_vec(), there + 1));
        Ok(there + 1)
    }
    fn delete_if(&self, _: &str, _: u64) -> Result<(), StoreError> {
        Err(StoreError::Precondition)
    }
}
struct HandClock(AtomicU64);
impl Clock for HandClock {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bl7_a_lease_that_ends_while_the_lock_is_waited_for_stops_the_write() {
    let mut n = Node::new("lease", false).await;
    let clock = Arc::new(HandClock(AtomicU64::new(1_000)));
    let cfg = LeaseConfig {
        ttl: 30,
        margin: 10,
    };
    let lease = Lease::new(
        Arc::new(Shelf::default()),
        clock.clone(),
        "lease",
        "me",
        cfg,
    );
    assert!(lease.try_acquire().unwrap());
    let key = load_probe_for(&n.dir, Ledger::Decisions).unwrap().0;
    let no = || Err("no key".to_string());
    n.app = router_with_lease(
        n.dir.clone(),
        Ok(Arc::new(Counting(key, n.signed.clone()))),
        no(),
        no(),
        Some(Arc::new(lease)),
    );
    let (before, signed) = (n.files(), n.signed.load(Ordering::SeqCst));
    let held = hold(&n.dir);
    std::thread::spawn(move || {
        std::thread::sleep(ms(500));
        clock.0.store(2_000, Ordering::SeqCst);
        std::thread::sleep(ms(500));
        drop(held);
    });
    let (status, _, text) = n.give(1).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{text}");
    assert!(text.contains("no writer lease"), "{text}");
    assert!(n.files() == before);
    assert_eq!(n.signed.load(Ordering::SeqCst), signed);
}

/// The server has one writer for its ledgers: a write to another one waits while the first waits for the lock, and then goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bl8_another_ledger_waits_behind_and_is_written() {
    let n = Node::new("other-ledger", false).await;
    let _held = hold(&n.dir);
    let start = Instant::now();
    let mut first = Box::pin(n.give(1));
    begin(&mut first).await;
    let mut second = Box::pin(n.post("/v1/evidence", EVIDENCE.into()));
    begin(&mut second).await;
    assert_eq!(first.await.0, StatusCode::SERVICE_UNAVAILABLE);
    let r = second.await;
    assert_eq!(r.0, StatusCode::OK, "{r:?}");
    let took = start.elapsed();
    assert!(took >= ms(4_500) && took < ms(20_000), "{took:?}");
}

/// The words of a held lock in the caller's own text are only that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bl9_a_request_that_carries_the_words_of_a_held_lock_is_not_waited_for() {
    let n = Node::new("words", false).await;
    let words = "the store is open elsewhere (another writer holds its lock file)";
    let start = Instant::now();
    let refused = n.post("/v1/decision", decision(1, words)).await;
    assert_eq!(refused.0, StatusCode::BAD_REQUEST, "{refused:?}");
    let in_input =
        decision(1, "nl_query").replace(r#""input":"q1""#, &format!(r#""input":"{words}""#));
    let taken = n.post("/v1/decision", in_input).await;
    assert_eq!(taken.0, StatusCode::OK, "{taken:?}");
    assert!(start.elapsed() < ms(4_000), "{:?}", start.elapsed());
}

/// A signer that does `then` when it is asked for its first signature, before it gives it.
struct Meanwhile {
    key: Probe,
    asked: AtomicUsize,
    then: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}
impl CheckpointSigner for Meanwhile {
    fn algorithm(&self) -> &'static str {
        "ML-DSA-65"
    }
    fn pubkey_hex(&self) -> String {
        self.key.pubkey_hex()
    }
    fn try_sign_hex(&self, msg: &[u8]) -> Result<String, SignError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        if let Some(then) = self.then.lock().unwrap().take() {
            then();
        }
        Ok(self.key.sign_hex(msg))
    }
}
fn served(dir: &Path, then: Box<dyn FnOnce() + Send>) -> (Router, Arc<Meanwhile>) {
    let key = load_probe_for(dir, Ledger::Decisions).unwrap().0;
    let signer = Arc::new(Meanwhile {
        key,
        asked: AtomicUsize::new(0),
        then: Mutex::new(Some(then)),
    });
    let no = || Err("no key".to_string());
    let app = router_with(dir.to_path_buf(), Ok(signer.clone()), no(), no());
    (app, signer)
}

/// The lock is free when the write looks, and another program has it when the event is signed: that one signature is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bl10_a_lock_taken_while_the_event_is_signed_costs_no_second_signature() {
    let mut n = Node::new("signing", false).await;
    let dir = n.dir.clone();
    let (app, signer) = served(
        &n.dir,
        Box::new(move || {
            let held = hold(&dir);
            std::thread::spawn(move || {
                std::thread::sleep(ms(1_000));
                drop(held);
            });
        }),
    );
    n.app = app;
    let r = n.give(1).await;
    assert_eq!(r.0, StatusCode::OK, "{r:?}");
    assert_eq!(n.records(), 2);
    // the event and its checkpoint
    assert_eq!(signer.asked.load(Ordering::SeqCst), 2);
}

/// The ledger changes to version 2 while the signed event waits: the version 1 event is not written, and one of version 2 is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bl11_an_event_signed_before_the_change_to_version_2_is_not_written() {
    let mut n = Node::new("change", false).await;
    let dir = n.dir.clone();
    let (app, signer) = served(
        &n.dir,
        Box::new(move || {
            let o = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-platinum"))
                .args(["names", dir.to_str().unwrap(), "--no-tenant", "--no-handle"])
                .args(["--synthetic", "no", "--auditors-read-v2"])
                .env_remove("PLATINUM_LEASE_BUCKET")
                .output()
                .unwrap();
            assert!(o.status.success(), "{o:?}");
            let held = hold(&dir);
            std::thread::spawn(move || {
                std::thread::sleep(ms(1_000));
                drop(held);
            });
        }),
    );
    n.app = app;
    let before = n.records();
    let r = n.give(1).await;
    assert_eq!(r.0, StatusCode::OK, "{r:?}");
    // the owner's record and the new one
    assert_eq!(n.records(), before + 2);
    // the event that was not written, the one that was, and its checkpoint
    assert_eq!(signer.asked.load(Ordering::SeqCst), 3);
    let text = String::from_utf8(n.files()[0].clone()).unwrap();
    let kinds: Vec<bool> = text
        .lines()
        .map(|l| entropa_ledger::is_version_2(&hex::decode(l).unwrap()))
        .collect();
    assert_eq!(kinds, [false, true, true]);
    entropa_platinum::verify(&n.dir).unwrap();
}

/// A request without a time of its own gets the one after the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bl12_the_time_in_an_event_is_not_the_time_before_the_wait() {
    for version_2 in [false, true] {
        let n = Node::new("time", version_2).await;
        let now = || {
            let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
            t.unwrap().as_secs()
        };
        let held = hold(&n.dir);
        let given_up = std::thread::spawn(move || {
            std::thread::sleep(ms(2_500));
            let t = now();
            drop(held);
            t
        });
        let r = n.give(1).await;
        assert_eq!(r.0, StatusCode::OK, "{r:?}");
        let given_up = given_up.join().unwrap();
        let text = String::from_utf8(n.files()[0].clone()).unwrap();
        let record = hex::decode(text.lines().last().unwrap()).unwrap();
        let (payload, _) = entropa_core::transparency_log::decode_record(&record).unwrap();
        let ts = entropa_ledger::decode_any(&payload).unwrap().ts();
        assert!(ts >= given_up, "version 2 {version_2}: {ts} {given_up}");
    }
}

/// A ledger whose change to version 2 is begun: header and lock folder are there, the owner's record is not.
async fn begun(tag: &str) -> Node {
    let n = Node::new(tag, false).await;
    let key = load_probe_for(&n.dir, Ledger::Decisions).unwrap().0;
    let at = n.dir.join("ledger");
    let mut s = entropa_ledger::FileStore::open_to_switch(&at, &key.pubkey_hex()).unwrap();
    s.switch_to_version_2().unwrap();
    n
}

/// Between two steps of the command that changes the ledger the server finds the change not finished: it waits, as for a held lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bl13_a_change_that_another_program_is_at_is_waited_for() {
    let n = begun("at-it").await;
    let before = n.records();
    let dir = n.dir.clone();
    let command = std::thread::spawn(move || {
        std::thread::sleep(ms(1_000));
        std::process::Command::new(env!("CARGO_BIN_EXE_entropa-platinum"))
            .args(["names", dir.to_str().unwrap(), "--no-tenant", "--no-handle"])
            .args(["--synthetic", "no", "--auditors-read-v2"])
            .env_remove("PLATINUM_LEASE_BUCKET")
            .output()
            .unwrap()
    });
    let r = n.give(1).await;
    let o = command.join().unwrap();
    assert!(o.status.success(), "{o:?}");
    assert_eq!(r.0, StatusCode::OK, "{r:?}");
    assert_eq!(n.records(), before + 2);
    entropa_platinum::verify(&n.dir).unwrap();
}

/// One that was really stopped is answered as before, only later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bl14_a_change_that_stays_stopped_is_500_after_the_wait_and_not_busy() {
    let n = begun("stopped").await;
    let (before, signed) = (n.files(), n.signed.load(Ordering::SeqCst));
    let start = Instant::now();
    let (status, after, text) = n.give(1).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{text}");
    assert_eq!((after, text.as_str()), (None, r#"{"error":"internal"}"#));
    let took = start.elapsed();
    assert!(took >= ms(4_500) && took < ms(20_000), "{took:?}");
    assert!(n.files() == before);
    assert_eq!(n.signed.load(Ordering::SeqCst), signed);
}
