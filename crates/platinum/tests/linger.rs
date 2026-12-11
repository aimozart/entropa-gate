//! An early refusal (413, body over the limit) is closed so that the refusal reaches the client: the server sends its answer,
//! closes its sending side, and takes the rest of the body within bounds (bytes, time, and a global number of such
//! connections) before it closes. Without that, the reset that answers unread data reaches a client that is still sending,
//! and some client systems (Windows) then drop the answer they already received. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::net::{Shutdown, TcpStream};
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::process::{Child, Command, Stdio};
#[cfg(unix)]
use std::time::{Duration, Instant};

/// The server's bounds, as documented: the most it takes after a refusal, the longest it waits overall and without a byte,
/// and how many connections may do so at once.
#[cfg(unix)]
const LINGER_BYTES: usize = 4 * 1024 * 1024;
#[cfg(unix)]
const LINGER_TOTAL: Duration = Duration::from_secs(2);
#[cfg(unix)]
const LINGER_MAX: usize = 32;
#[cfg(unix)]
const LIMIT: usize = 2 * 1024 * 1024;
#[cfg(unix)]
const REFUSAL_BODY: &str = "Failed to buffer the request body: length limit exceeded";
#[cfg(unix)]
const REQ: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"How many claims were denied by payer?","output":"SELECT payer_id FROM platinum_denials_by_payer LIMIT 10","run_id":"run-linger-1","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;

#[cfg(unix)]
struct Server {
    child: Child,
    port: u16,
    dir: PathBuf,
}
#[cfg(unix)]
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(unix)]
fn exe() -> &'static str {
    env!("CARGO_BIN_EXE_entropa-platinum")
}

#[cfg(unix)]
fn start(name: &str) -> Server {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    for _ in 0..10 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "linger-{name}-{}-{nanos}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        assert!(Command::new(exe())
            .args(["init", dir.to_str().unwrap()])
            .status()
            .unwrap()
            .success());
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut child = Command::new(exe())
            .args(["serve", dir.to_str().unwrap()])
            .env("PORT", port.to_string())
            .env("BIND", "127.0.0.1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let want = Command::new(exe())
            .args(["pubkey", dir.to_str().unwrap()])
            .output()
            .unwrap();
        let want = String::from_utf8_lossy(&want.stdout).trim().to_string();
        for _ in 0..100 {
            if child.try_wait().ok().flatten().is_some() {
                break;
            }
            let (c, b) = get(port, "/v1/pubkey");
            if c == 200 && b.trim() == want && !want.is_empty() {
                return Server { child, port, dir };
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    panic!("server did not start");
}

#[cfg(unix)]
fn get(port: u16, path: &str) -> (u16, String) {
    let Ok(mut c) = TcpStream::connect(("127.0.0.1", port)) else {
        return (0, String::new());
    };
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let _ = c.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    let mut out = String::new();
    let _ = c.read_to_string(&mut out);
    split(&out)
}

#[cfg(unix)]
fn split(out: &str) -> (u16, String) {
    let code = out
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (code, out.split("\r\n\r\n").nth(1).unwrap_or("").to_string())
}

/// Open a POST that announces `total` body bytes, send just over the limit, and read the answer to its end (EOF).
/// Returns the connection (still open for sending) and the status and body read.
#[cfg(unix)]
fn refused(port: u16, total: usize) -> (TcpStream, u16, String) {
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(format!("POST /v1/decision HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {total}\r\nContent-Type: application/json\r\n\r\n").as_bytes())
        .unwrap();
    c.write_all(&vec![b'x'; LIMIT + 64 * 1024]).unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match c.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) => panic!("the answer was cut off by {e:?} after {} bytes", out.len()),
        }
    }
    let (code, body) = split(&String::from_utf8_lossy(&out));
    (c, code, body)
}

/// Send `chunk`-sized writes of `per` bytes every `gap` until a write fails or `limit` passes. Returns (bytes sent, when the
/// first write failed, measured from the start), or None if no write failed in time.
#[cfg(unix)]
fn send_until_refused(
    c: &mut TcpStream,
    per: usize,
    gap: Duration,
    limit: Duration,
) -> (usize, Option<Duration>) {
    let t = Instant::now();
    let chunk = vec![b'y'; per];
    let mut sent = 0;
    while t.elapsed() < limit {
        if c.write_all(&chunk).is_err() {
            return (sent, Some(t.elapsed()));
        }
        sent += per;
        if !gap.is_zero() {
            std::thread::sleep(gap);
        }
    }
    (sent, None)
}

// Unix only: starts the real server, whose init makes a key file, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn l1_after_an_early_refusal_the_rest_of_a_body_within_the_bounds_is_taken_not_reset() {
    let s = start("l1");
    let total = LIMIT + 3 * 1024 * 1024;
    let (mut c, code, body) = refused(s.port, total);
    assert_eq!(code, 413);
    assert_eq!(body, REFUSAL_BODY, "the refusal text is unchanged");
    // the client goes on sending the body it announced (a client that writes everything before it reads does exactly this)
    std::thread::sleep(Duration::from_millis(100));
    let rest = total - (LIMIT + 64 * 1024);
    let mut sent = 0;
    while sent < rest {
        let n = (rest - sent).min(64 * 1024);
        c.write_all(&vec![b'y'; n]).unwrap_or_else(|e| {
            panic!("the server reset the connection after {sent} of {rest} remaining bytes: {e:?}")
        });
        sent += n;
    }
    c.shutdown(Shutdown::Write).unwrap();
}

// Unix only: starts the real server, whose init makes a key file, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn l2_a_slow_writer_after_a_refusal_is_cut_off_within_the_time_bound() {
    let s = start("l2");
    let (mut c, code, _) = refused(s.port, 64 * 1024 * 1024);
    assert_eq!(code, 413);
    let (_, failed) = send_until_refused(
        &mut c,
        1,
        Duration::from_millis(100),
        Duration::from_secs(10),
    );
    let failed = failed.expect("the server kept a slow writer for 10 s");
    assert!(
        failed <= LINGER_TOTAL + Duration::from_secs(1),
        "cut off only after {failed:?}"
    );
    assert_eq!(get(s.port, "/healthz").0, 200);
}

// Unix only: starts the real server, whose init makes a key file, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn l3_an_endless_body_after_a_refusal_is_cut_off_by_the_byte_bound_before_the_time_bound() {
    let s = start("l3");
    let (mut c, code, _) = refused(s.port, usize::MAX / 2);
    assert_eq!(code, 413);
    let (sent, failed) =
        send_until_refused(&mut c, 64 * 1024, Duration::ZERO, Duration::from_secs(10));
    let failed = failed.expect("the server took an endless body for 10 s");
    // loopback moves the byte bound in far less than the time bound, so an end before it shows the byte bound acted
    assert!(failed < LINGER_TOTAL, "cut off only after {failed:?}");
    // what the client could send is the bound plus what the two socket buffers hold
    assert!(
        sent <= LINGER_BYTES + 64 * 1024 * 1024,
        "{sent} bytes were taken"
    );
}

// Unix only: starts the real server, whose init makes a key file, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn l4_many_refused_slow_writers_hold_at_most_the_global_number_and_the_server_stays_responsive() {
    let s = start("l4");
    let port = s.port;
    let holders = 3 * LINGER_MAX;
    let handles: Vec<_> = (0..holders)
        .map(|_| {
            std::thread::spawn(move || {
                let (mut c, code, _) = refused(port, 64 * 1024 * 1024);
                assert_eq!(code, 413, "every refusal is still answered");
                send_until_refused(
                    &mut c,
                    1,
                    Duration::from_millis(100),
                    Duration::from_secs(10),
                )
                .1
            })
        })
        .collect();
    // while they hold or are refused, the server answers at once
    for _ in 0..10 {
        let t = Instant::now();
        assert_eq!(get(port, "/healthz").0, 200);
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "healthz took {:?}",
            t.elapsed()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let ends: Vec<Duration> = handles
        .into_iter()
        .map(|h| h.join().unwrap().expect("a slow writer was kept for 10 s"))
        .collect();
    let held = ends
        .iter()
        .filter(|d| **d > Duration::from_millis(500))
        .count();
    assert!(
        held <= LINGER_MAX,
        "{held} connections were held past 0.5 s"
    );
    assert!(
        ends.iter()
            .all(|d| *d <= LINGER_TOTAL + Duration::from_secs(1)),
        "{ends:?}"
    );
    // the slots come back: a later refusal still ends cleanly
    let (_, code, body) = refused(port, LIMIT + 1024 * 1024);
    assert_eq!((code, body.as_str()), (413, REFUSAL_BODY));
}

// Unix only: starts the real server, whose init makes a key file, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn l5_a_flood_of_oversize_requests_is_refused_every_time_and_records_nothing() {
    let s = start("l5");
    let port = s.port;
    let per_thread = 50;
    let handles: Vec<_> = (0..40)
        .map(|_| {
            std::thread::spawn(move || {
                (0..per_thread)
                    .map(|_| refused(port, LIMIT + 1024 * 1024).1)
                    .filter(|c| *c == 413)
                    .count()
            })
        })
        .collect();
    let answered: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
    assert_eq!(
        answered,
        40 * per_thread,
        "every oversize request got its 413"
    );
    let (code, body) = get(port, "/v1/verify");
    assert_eq!(code, 200);
    assert!(
        body.contains("records=0"),
        "a refused body was recorded: {body}"
    );
    let _ = &s.dir;
}

// Unix only: starts the real server, whose init makes a key file, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn l6_a_normal_request_is_not_slowed_by_the_close() {
    let s = start("l6");
    for _ in 0..5 {
        let mut c = TcpStream::connect(("127.0.0.1", s.port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let t = Instant::now();
        c.write_all(format!("POST /v1/decision HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\nContent-Type: application/json\r\n\r\n{REQ}", REQ.len()).as_bytes())
            .unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        assert_eq!(split(&out).0, 200, "{out}");
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "answer and close took {:?}",
            t.elapsed()
        );
    }
}

// Unix only: starts the real server (its init makes a key file) and stops it with a signal
#[cfg(unix)]
#[test]
fn l7_the_server_stops_at_once_while_connections_linger() {
    let mut s = start("l7");
    let port = s.port;
    let holders: Vec<TcpStream> = (0..8).map(|_| refused(port, 64 * 1024 * 1024).0).collect();
    let pid = s.child.id().to_string();
    let t = Instant::now();
    assert!(Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .unwrap()
        .success());
    loop {
        if s.child.try_wait().unwrap().is_some() {
            break;
        }
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "the server did not stop within 1 s"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(holders);
}

/// Off Unix there is no owner-only access check yet, so init refuses with the documented message and no key file exists afterwards
/// (fail closed). It runs only off Unix (the Windows job); on Linux and macOS it is compiled out.
// Runs off Unix: it checks that init refuses there and makes no key
#[cfg(not(unix))]
#[test]
fn off_unix_init_refuses_and_leaves_no_key_file() {
    let d = std::env::temp_dir().join(format!("linger-off-unix-{}", std::process::id()));
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-platinum"))
        .args(["init", d.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!o.status.success(), "init was not refused off Unix");
    let e = String::from_utf8_lossy(&o.stderr);
    assert!(
        e.contains("key files are not supported on this platform yet"),
        "{e}"
    );
    for k in ["decisions.key", "evidence.key", "platinum.key"] {
        assert!(!d.join(k).exists(), "{k} was written off Unix");
    }
}
