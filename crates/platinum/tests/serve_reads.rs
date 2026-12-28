//! Verify and export copy a whole ledger and replay the copy, so at most a few run at once (PLATINUM_MAX_READS, default 2):
//! one more is answered 503 at once with a fixed body and a Retry-After, and a slot comes back when a read ends, also one
//! whose client went away or whose work panicked. The setting is checked at start: a value that is not text, not a whole
//! number, below 1 or above 64 stops the server from starting. Synthetic keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use entropa_platinum::serve::{router_with_read_pause, ReadPause};
use entropa_platinum::{init, shared_signer_for, Ledger};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use tower::ServiceExt;

const LIMIT: usize = 2;
const BUSY_BODY: &str = "{\"error\":\"too many reads at once, retry later\"}";

/// Makes every temporary directory name of this process unique, also for two calls in one clock tick.
static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn node(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "serve-reads-{tag}-{}-{nanos}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    init(&d).unwrap();
    d
}

/// Holds every read that reaches it until opened; counts the reads that reached it. With `panics` set, the first that
/// many reads panic there instead of waiting.
struct Gate {
    open: Mutex<bool>,
    cv: Condvar,
    reached: AtomicUsize,
    panics: usize,
}
impl Gate {
    fn new(panics: usize) -> Arc<Self> {
        Arc::new(Gate {
            open: Mutex::new(false),
            cv: Condvar::new(),
            reached: AtomicUsize::new(0),
            panics,
        })
    }
    fn pause(self: &Arc<Self>) -> ReadPause {
        let g = self.clone();
        Arc::new(move || {
            let n = g.reached.fetch_add(1, Ordering::SeqCst);
            assert!(n >= g.panics, "a read that panics while it holds its copy");
            let mut o = g.open.lock().unwrap();
            while !*o {
                o = g.cv.wait(o).unwrap();
            }
        })
    }
    fn release(&self) {
        *self.open.lock().unwrap() = true;
        self.cv.notify_all();
    }
    fn close(&self) {
        *self.open.lock().unwrap() = false;
    }
    fn reached(&self) -> usize {
        self.reached.load(Ordering::SeqCst)
    }
}
/// Opens the gate when a test ends, passing or not, so no read stays held.
struct OpenOnDrop(Arc<Gate>);
impl Drop for OpenOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}

fn app(tag: &str, g: &Arc<Gate>) -> Router {
    let d = node(tag);
    let s = |l| shared_signer_for(&d, l);
    router_with_read_pause(
        d.clone(),
        s(Ledger::Decisions),
        s(Ledger::Evidence),
        s(Ledger::Council),
        g.pause(),
    )
}

async fn get(app: &Router, path: &str) -> (StatusCode, Option<String>, String) {
    let r = app
        .clone()
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = r.status();
    let retry = r
        .headers()
        .get("retry-after")
        .map(|v| v.to_str().unwrap().to_string());
    let body = axum::body::to_bytes(r.into_body(), 1 << 24).await.unwrap();
    (status, retry, String::from_utf8(body.to_vec()).unwrap())
}

/// Wait (at most 10 s) until `n` reads are held at the gate.
async fn until_reached(g: &Gate, n: usize) {
    for _ in 0..1000 {
        if g.reached() >= n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("only {} of {n} reads reached the gate", g.reached());
}

/// With LIMIT reads held, the next read (any verify or export route) is answered 503 at once, with the fixed body and a
/// Retry-After; returns the held reads' tasks.
async fn full_then_busy(
    app: &Router,
    g: &Arc<Gate>,
    already: usize,
) -> Vec<tokio::task::JoinHandle<(StatusCode, Option<String>, String)>> {
    let mut held = Vec::new();
    for i in 0..LIMIT {
        let a = app.clone();
        let path = if i % 2 == 0 {
            "/v1/verify"
        } else {
            "/v1/export"
        };
        held.push(tokio::spawn(async move { get(&a, path).await }));
    }
    until_reached(g, already + LIMIT).await;
    for path in [
        "/v1/verify",
        "/v1/export",
        "/v1/evidence/verify",
        "/v1/evidence/export",
        "/v1/council/verify",
        "/v1/council/export",
    ] {
        let r = tokio::time::timeout(Duration::from_secs(3), get(app, path)).await;
        let (status, retry, body) = r.unwrap_or_else(|_| {
            panic!("{path}: with {LIMIT} reads held it waited instead of answering 503")
        });
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
        assert_eq!(body, BUSY_BODY, "{path}");
        assert!(
            retry
                .as_deref()
                .is_some_and(|v| v.parse::<u32>().is_ok_and(|n| n > 0)),
            "{path}: Retry-After {retry:?}"
        );
    }
    assert_eq!(
        g.reached(),
        already + LIMIT,
        "a refused read reached the copy"
    );
    held
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rd1_one_read_past_the_limit_is_answered_503_and_slots_come_back_after() {
    let g = Gate::new(0);
    let _open = OpenOnDrop(g.clone());
    let app = app("rd1", &g);
    let held = full_then_busy(&app, &g, 0).await;
    g.release();
    for h in held {
        let (status, _, body) = h.await.unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    // the slots are back: LIMIT reads are held again and one more is refused again
    g.close();
    let held = full_then_busy(&app, &g, LIMIT).await;
    g.release();
    for h in held {
        assert_eq!(h.await.unwrap().0, StatusCode::OK);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rd2_a_read_whose_client_went_away_gives_its_slot_back_when_its_work_ends() {
    let g = Gate::new(0);
    let _open = OpenOnDrop(g.clone());
    let app = app("rd2", &g);
    let held = full_then_busy(&app, &g, 0).await;
    // the clients go away while their reads hold copies
    for h in &held {
        h.abort();
    }
    g.release();
    for h in held {
        assert!(h.await.unwrap_err().is_cancelled());
    }
    // the cut reads end on their own; then exactly LIMIT slots are free again
    tokio::time::sleep(Duration::from_millis(300)).await;
    g.close();
    let held = full_then_busy(&app, &g, LIMIT).await;
    g.release();
    for h in held {
        assert_eq!(h.await.unwrap().0, StatusCode::OK);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rd3_a_read_that_panics_gives_its_slot_back() {
    let g = Gate::new(LIMIT);
    let _open = OpenOnDrop(g.clone());
    let app = app("rd3", &g);
    for path in ["/v1/verify", "/v1/evidence/export"] {
        let (status, _, body) = get(&app, path).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{path}: {body}");
        assert_eq!(body, "internal", "{path}");
    }
    let held = full_then_busy(&app, &g, LIMIT).await;
    g.release();
    for h in held {
        assert_eq!(h.await.unwrap().0, StatusCode::OK);
    }
}

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn healthy(port: u16) -> bool {
    let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    if s.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out.starts_with("HTTP/1.1 200")
}

/// Start `serve` with PLATINUM_MAX_READS set to `value` on a free loopback port: Ok when it answers /healthz, Err with
/// what it wrote to stderr when it stops first.
fn start_with(tag: &str, value: &std::ffi::OsStr) -> Result<Server, String> {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "serve-reads-bin-{tag}-{}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    let ok = Command::new(env!("CARGO_BIN_EXE_entropa-platinum"))
        .args(["init", d.to_str().unwrap()])
        .stdout(Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(ok);
    let mut child = Command::new(env!("CARGO_BIN_EXE_entropa-platinum"))
        .args(["serve", d.to_str().unwrap()])
        // port 0: the server gets a free port by binding it, so no other test can have it
        .env("PORT", "0")
        .env("BIND", "127.0.0.1")
        .env_remove("ENTROPA_GCP_KMS_KEY")
        .env_remove("PLATINUM_LEASE_BUCKET")
        .env("PLATINUM_MAX_READS", value)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let mut srv = Server(child);
    let mut first = String::new();
    stderr.read_line(&mut first).unwrap();
    let Some(port) = first
        .trim()
        .strip_prefix("listening on 127.0.0.1:")
        .and_then(|p| p.parse::<u16>().ok())
    else {
        stderr.read_to_string(&mut first).unwrap();
        let _ = srv.0.wait();
        return Err(first);
    };
    // read on, so that the server is never stopped by a full or closed pipe
    std::thread::spawn(move || std::io::copy(&mut stderr, &mut std::io::sink()));
    for _ in 0..200 {
        if healthy(port) {
            return Ok(srv);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("{tag}: the server neither started nor stopped");
}

// Unix only: a value that is not text is made from raw bytes
#[cfg(unix)]
#[test]
fn rd4_a_read_limit_that_is_not_a_whole_number_from_1_to_64_stops_the_server_from_starting() {
    use std::os::unix::ffi::OsStrExt;
    let bad: [(&str, &std::ffi::OsStr); 7] = [
        ("zero", "0".as_ref()),
        ("negative", "-1".as_ref()),
        ("word", "two".as_ref()),
        ("fraction", "1.5".as_ref()),
        ("over", "65".as_ref()),
        ("huge", "18446744073709551616".as_ref()),
        ("not-text", std::ffi::OsStr::from_bytes(b"\xff2")),
    ];
    for (tag, v) in bad {
        match start_with(tag, v) {
            Ok(_) => panic!("{tag}: the server started with PLATINUM_MAX_READS={v:?}"),
            Err(e) => assert!(e.contains("PLATINUM_MAX_READS"), "{tag}: {e}"),
        }
    }
    for (tag, v) in [("one", "1"), ("three", "3"), ("max", "64")] {
        assert!(
            start_with(tag, v.as_ref()).is_ok(),
            "{tag}: {v} should start"
        );
    }
}
