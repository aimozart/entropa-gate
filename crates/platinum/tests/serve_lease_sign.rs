//! A write that loses the writer lease while it is being signed is never written: the lease is checked again after the
//! signing, right before the record line, and the write is answered 503. The signer here is a stand-in around the node's own
//! key that, at one of its signatures, moves the clock past the lease's expiry and lets another holder take the lease (as a
//! slow remote signer would). In-memory object store and a hand-moved clock; synthetic keys; no network.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use axum::body::Body;
use axum::http::{Request, StatusCode};
use entropa_core::{CheckpointSigner, SignError};
use entropa_platinum::lease::{Clock, Lease, LeaseConfig, ObjectStore, StoreError};
use entropa_platinum::serve::router_with_lease;
use entropa_platinum::{init, load_probe_for, Ledger, SharedSigner};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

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

const NAME: &str = "ledger/writer-lease";
const CFG: LeaseConfig = LeaseConfig {
    ttl: 30,
    margin: 10,
};

/// Makes every temporary directory name of this process unique, also for two calls in one clock tick.
static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn setup(tag: &str) -> (PathBuf, Arc<FakeStore>, Arc<HandClock>) {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "serve-lease-sign-{tag}-{}-{nanos}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    init(&d).unwrap();
    (
        d,
        Arc::new(FakeStore::default()),
        Arc::new(HandClock(AtomicU64::new(1_000))),
    )
}

fn signer(d: &std::path::Path, l: Ledger) -> SharedSigner {
    Arc::new(load_probe_for(d, l).unwrap().0)
}

fn decision() -> String {
    r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"run-1","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#.to_string()
}

async fn call(app: &axum::Router, method: &str, path: &str, body: String) -> (StatusCode, String) {
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    let s = r.status();
    let b = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
    (s, String::from_utf8_lossy(&b).to_string())
}

/// The node's key, except that its `at`-th signature (1: the event, 2: the checkpoint) first lets the lease run out and
/// another holder take it.
struct SlowSigner {
    inner: SharedSigner,
    calls: AtomicU64,
    at: u64,
    clock: Arc<HandClock>,
    other: Lease,
}
impl CheckpointSigner for SlowSigner {
    fn algorithm(&self) -> &'static str {
        self.inner.algorithm()
    }
    fn pubkey_hex(&self) -> String {
        self.inner.pubkey_hex()
    }
    fn try_sign_hex(&self, msg: &[u8]) -> Result<String, SignError> {
        if self.calls.fetch_add(1, Ordering::SeqCst) + 1 == self.at {
            self.clock.0.store(1_031, Ordering::SeqCst);
            assert!(
                self.other.try_acquire().unwrap(),
                "the other holder did not take the run-out lease"
            );
        }
        self.inner.try_sign_hex(msg)
    }
}

async fn lost_while_signing(tag: &str, at: u64) {
    let (d, store, clock) = setup(tag);
    let mine = Arc::new(Lease::new(store.clone(), clock.clone(), NAME, "me", CFG));
    assert!(mine.try_acquire().unwrap());
    let slow: SharedSigner = Arc::new(SlowSigner {
        inner: signer(&d, Ledger::Decisions),
        calls: AtomicU64::new(0),
        at,
        clock: clock.clone(),
        other: Lease::new(store.clone(), clock.clone(), NAME, "other", CFG),
    });
    let app = router_with_lease(
        d.clone(),
        Ok(slow),
        Ok(signer(&d, Ledger::Decisions)),
        Ok(signer(&d, Ledger::Decisions)),
        Some(mine),
    );
    let (s, b) = call(&app, "POST", "/v1/decision", decision()).await;
    assert_eq!(
        s,
        StatusCode::SERVICE_UNAVAILABLE,
        "a write after the lease was lost: {b}"
    );
    assert!(b.contains("no writer lease"), "{b}");
    let (_, b) = call(&app, "GET", "/v1/verify", String::new()).await;
    assert!(
        b.contains("records=0"),
        "a record was written after the lease was lost: {b}"
    );
}

#[tokio::test]
async fn sv5a_a_lease_lost_while_the_event_is_signed_writes_nothing() {
    lost_while_signing("sv5a", 1).await;
}

#[tokio::test]
async fn sv5b_a_lease_lost_while_the_checkpoint_is_signed_writes_nothing() {
    lost_while_signing("sv5b", 2).await;
}
