//! The server with a writer lease: writes are refused (503) unless this server holds the lease, reads still answer, and a
//! lease lost while serving stops writes at once. In-memory object store and a hand-moved clock; synthetic keys; no network.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use axum::body::Body;
use axum::http::{Request, StatusCode};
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
        "serve-lease-{tag}-{}-{nanos}-{}",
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

fn app(d: &std::path::Path, lease: Arc<Lease>) -> axum::Router {
    router_with_lease(
        d.to_path_buf(),
        Ok(signer(d, Ledger::Decisions)),
        Ok(signer(d, Ledger::Decisions)),
        Ok(signer(d, Ledger::Decisions)),
        Some(lease),
    )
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

#[tokio::test]
async fn sl1_without_the_lease_every_write_is_refused_and_reads_still_answer() {
    let (d, store, clock) = setup("sl1");
    let other = Lease::new(store.clone(), clock.clone(), NAME, "other", CFG);
    assert!(other.try_acquire().unwrap());
    let mine = Arc::new(Lease::new(store.clone(), clock.clone(), NAME, "me", CFG));
    assert!(!mine.try_acquire().unwrap());
    let app = app(&d, mine);
    for path in ["/v1/decision", "/v1/evidence", "/v1/council"] {
        let (s, b) = call(&app, "POST", path, decision()).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{path}: {b}");
        assert!(b.contains("no writer lease"), "{path}: {b}");
    }
    let (s, b) = call(&app, "GET", "/v1/verify", String::new()).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(b.contains("records=0"), "{b}");
}

#[tokio::test]
async fn sl2_a_lease_lost_while_serving_stops_writes_at_once() {
    let (d, store, clock) = setup("sl2");
    let mine = Arc::new(Lease::new(store.clone(), clock.clone(), NAME, "me", CFG));
    assert!(mine.try_acquire().unwrap());
    let app = app(&d, mine);
    let (s, b) = call(&app, "POST", "/v1/decision", decision()).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    // another writer takes the lease object behind this server's back
    store.objects.lock().unwrap().insert(
        NAME.to_string(),
        (br#"{"holder":"other","expires_at":99999}"#.to_vec(), 999),
    );
    let (s, b) = call(&app, "POST", "/v1/decision", decision()).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{b}");
    let (_, b) = call(&app, "GET", "/v1/verify", String::new()).await;
    assert!(b.contains("records=1"), "{b}");
}

#[test]
fn sl3_a_tick_takes_a_free_lease_renews_a_held_one_and_waits_on_a_live_one() {
    let (_d, store, clock) = setup("sl3");
    let a = Lease::new(store.clone(), clock.clone(), NAME, "a", CFG);
    let b = Lease::new(store.clone(), clock.clone(), NAME, "b", CFG);
    assert!(a.tick().unwrap(), "a free lease was not taken");
    assert!(!b.tick().unwrap(), "a live lease was taken");
    clock.0.store(1_025, Ordering::SeqCst);
    assert!(!a.may_write(), "5 s left is inside the margin");
    assert!(a.tick().unwrap(), "a held lease was not renewed");
    assert!(a.may_write(), "a renewal did not move the expiry");
    assert!(!b.tick().unwrap());
    assert!(!b.may_write());
}
