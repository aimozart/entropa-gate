//! The witness server's connection limits over real loopback sockets: a slow body, a slow header block and the
//! connection cap. All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_witnessd::{app, serve, FileStateStore, ServeLimits, WitnessConfig};
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn tmp(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "wsl-{name}-{}-{nanos}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ))
}

/// Start a witness with `limits` on a free loopback port; returns the port.
fn start(name: &str, limits: ServeLimits) -> u16 {
    let dir = tmp(name);
    std::fs::create_dir_all(&dir).unwrap();
    let log_key = Probe::from_signing_key_hex(&"5c".repeat(32)).unwrap();
    let witness_key = Probe::from_signing_key_hex(&"9a".repeat(32)).unwrap();
    let cfg = WitnessConfig {
        logs: vec![(log_key.pubkey_hex(), true)],
    };
    let router = app(
        cfg,
        FileStateStore::open(&dir).unwrap(),
        Box::new(witness_key),
    )
    .unwrap();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let _ = serve(
                tokio::net::TcpListener::from_std(l).unwrap(),
                router,
                limits,
            )
            .await;
        });
    });
    port
}

fn limits(header: u64, body: u64, max_connections: usize) -> ServeLimits {
    ServeLimits {
        header: Duration::from_secs(header),
        body: Duration::from_secs(body),
        max_connections,
    }
}

/// Reads until the server closes the connection or `wait` passes. `Some(text)` if it closed (or answered and closed)
/// in time, `None` if the connection was still open at the end.
fn closed_within(c: &mut TcpStream, wait: Duration) -> Option<String> {
    let end = Instant::now() + wait;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        c.set_read_timeout(Some(left)).unwrap();
        match c.read(&mut buf) {
            Ok(0) => return Some(String::from_utf8_lossy(&out).into_owned()),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::ConnectionReset => {
                return Some(String::from_utf8_lossy(&out).into_owned())
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return None
            }
            Err(e) => panic!("read: {e}"),
        }
    }
}

/// The first line of an HTTP answer read within `wait`, or `None` if nothing came.
fn answer_within(c: &mut TcpStream, wait: Duration) -> Option<String> {
    c.set_read_timeout(Some(wait)).unwrap();
    let mut buf = [0u8; 4096];
    match c.read(&mut buf) {
        Ok(n) if n > 0 => Some(
            String::from_utf8_lossy(&buf[..n])
                .lines()
                .next()
                .unwrap_or("")
                .to_string(),
        ),
        _ => None,
    }
}

#[test]
fn sl1_a_body_that_stops_arriving_is_ended_within_the_body_limit() {
    let port = start("sl1", limits(10, 1, 8));
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.write_all(b"POST /v1/cosign HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{").unwrap();
    let got = closed_within(&mut c, Duration::from_secs(10));
    let text = got.expect("a body that stopped after 1 of 1000 bytes kept its connection open for 10 s (body limit 1 s)");
    assert!(
        text.is_empty() || text.starts_with("HTTP/1.1 408"),
        "the slow body was answered with something other than a timeout: {text:?}"
    );
}

#[test]
fn sl2_a_header_block_that_stops_arriving_is_ended_within_the_header_limit() {
    let port = start("sl2", limits(1, 30, 8));
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.write_all(b"POST /v1/cosign HTTP/1.1\r\nHost: x\r\n")
        .unwrap();
    let got = closed_within(&mut c, Duration::from_secs(10));
    let text = got.expect(
        "a header block that stopped half way kept its connection open for 10 s (header limit 1 s)",
    );
    assert!(
        text.is_empty() || text.starts_with("HTTP/1.1 408"),
        "the slow header block was answered with something other than a timeout: {text:?}"
    );
}

#[test]
fn sl3_connections_over_the_cap_wait_until_one_is_free() {
    let port = start("sl3", limits(30, 30, 2));
    // two connections hold both slots: each is accepted and sends nothing yet
    let held: Vec<TcpStream> = (0..2)
        .map(|_| TcpStream::connect(("127.0.0.1", port)).unwrap())
        .collect();
    // let the server accept both before the third arrives
    let mut probe = TcpStream::connect(("127.0.0.1", port)).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    probe
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .unwrap();
    assert_eq!(
        answer_within(&mut probe, Duration::from_millis(1500)),
        None,
        "a third connection was served while the cap of 2 was taken"
    );
    // freeing one slot lets the waiting connection through
    drop(held);
    let line = answer_within(&mut probe, Duration::from_secs(10));
    assert_eq!(
        line.as_deref(),
        Some("HTTP/1.1 200 OK"),
        "the waiting connection was not served after a slot was freed"
    );
}

#[test]
fn sl4_a_normal_request_is_served_within_the_limits() {
    let port = start("sl4", limits(1, 1, 2));
    for _ in 0..5 {
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .unwrap();
        assert_eq!(
            answer_within(&mut c, Duration::from_secs(10)).as_deref(),
            Some("HTTP/1.1 200 OK")
        );
    }
}

#[test]
fn sl5_the_limits_have_their_defaults_when_unset() {
    let d = ServeLimits::from_env();
    assert_eq!(d, limits(10, 30, 64));
}

#[test]
fn sl6_clients_that_pipeline_and_never_read_do_not_keep_every_slot() {
    // the default limits, and every one of the 64 slots taken by a client that asks and asks and reads nothing
    let port = start("sl6", limits(10, 30, 64));
    let ask = b"GET /v1/pubkey HTTP/1.1\r\nHost: x\r\n\r\n".repeat(3000);
    let held: Vec<TcpStream> = (0..64)
        .map(|_| {
            let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
            c.set_write_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            let _ = c.write_all(&ask);
            c
        })
        .collect();
    std::thread::sleep(Duration::from_millis(500));
    let mut probe = TcpStream::connect(("127.0.0.1", port)).unwrap();
    probe
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .unwrap();
    // the connection deadline is 45 s by default; a margin on top
    let line = answer_within(&mut probe, Duration::from_secs(60));
    drop(held);
    assert_eq!(
        line.as_deref(),
        Some("HTTP/1.1 200 OK"),
        "healthz was not answered while 64 clients that never read held the slots"
    );
}

#[test]
fn sl7_one_request_is_served_on_a_connection() {
    let port = start("sl7", limits(10, 30, 8));
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.write_all(&b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n".repeat(3))
        .unwrap();
    let text = closed_within(&mut c, Duration::from_secs(5))
        .expect("the connection was kept open after its answer");
    assert_eq!(text.matches("HTTP/1.1 200").count(), 1, "{text:?}");
}
