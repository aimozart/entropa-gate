//! The server's connection limits, on loopback only: a client that sends its headers too slowly is cut off, a body that
//! stalls is cut off, open connections are capped, and with no BIND setting the server listens on 127.0.0.1 only (the
//! deploy script sets BIND=0.0.0.0 itself). Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Makes every temporary directory name of this process unique, also for two calls in one clock tick.
static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn node(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "serve-limits-{tag}-{}-{nanos}-{}",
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
    d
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

/// Start `serve` with extra settings on a free loopback port (BIND=127.0.0.1 unless `bind` says otherwise).
fn start(tag: &str, env: &[(&str, &str)], bind: Option<&str>) -> (Server, u16) {
    start_on(tag, env, bind, free_port)
}

/// A port that nothing listens on at this moment (another server may take it before ours does).
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// `start`, with the ports to try taken from `next_port`.
fn start_on(
    tag: &str,
    env: &[(&str, &str)],
    bind: Option<&str>,
    mut next_port: impl FnMut() -> u16,
) -> (Server, u16) {
    let d = node(tag);
    for _ in 0..10 {
        let port = next_port();
        let mut c = Command::new(env!("CARGO_BIN_EXE_entropa-platinum"));
        c.args(["serve", d.to_str().unwrap()])
            .env("PORT", port.to_string())
            .env_remove("ENTROPA_GCP_KMS_KEY")
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        match bind {
            Some(b) => c.env("BIND", b),
            None => c.env_remove("BIND"),
        };
        for (k, v) in env {
            c.env(k, v);
        }
        let mut srv = Server(c.spawn().unwrap());
        // an answer on the port alone could come from another server that got the port first
        if !first_line(&mut srv).ends_with(&format!(":{port}")) {
            continue;
        }
        for _ in 0..100 {
            if healthy(port) {
                return (srv, port);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    panic!("server did not start");
}

/// The server's first stderr line (it names the address once the port is bound), or an empty string if none came within
/// 10 s. Read on a thread, which goes on reading so that the server is never stopped by a full or closed pipe.
fn first_line(srv: &mut Server) -> String {
    let stderr = srv.0.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut lines = BufReader::new(stderr);
        let mut line = String::new();
        let _ = lines.read_line(&mut line);
        let _ = tx.send(line);
        let _ = std::io::copy(&mut lines, &mut std::io::sink());
    });
    rx.recv_timeout(Duration::from_secs(10))
        .map_or_else(|_| String::new(), |line| line.trim().to_string())
}

/// True when the server closed the connection within `within` (a read returns end of file or a reset).
fn closed_within(s: &mut TcpStream, within: Duration) -> bool {
    s.set_read_timeout(Some(within)).unwrap();
    let mut buf = [0u8; 512];
    loop {
        match s.read(&mut buf) {
            Ok(0) => return true,
            Ok(_) => continue, // an error answer (408) before the close is fine
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return false
            }
            Err(_) => return true,
        }
    }
}

#[test]
fn l0_another_server_on_the_port_is_not_taken_for_ours() {
    let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = other.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in other.incoming().flatten() {
            let _ = s.read(&mut [0u8; 512]);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    });
    let mut first = Some(taken);
    let (_srv, port) = start_on("l0", &[], None, || first.take().unwrap_or_else(free_port));
    assert_ne!(port, taken, "another server's answer was taken for ours");
}

#[test]
fn l1_a_client_that_sends_its_headers_too_slowly_is_cut_off() {
    let (_srv, port) = start("l1", &[("PLATINUM_HEADER_TIMEOUT_SECS", "1")], None);
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n")
        .unwrap();
    assert!(
        closed_within(&mut s, Duration::from_secs(6)),
        "a half-sent header kept the connection open"
    );
}

#[test]
fn l2_a_body_that_stalls_is_cut_off() {
    let (_srv, port) = start("l2", &[("PLATINUM_BODY_TIMEOUT_SECS", "1")], None);
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.write_all(b"POST /v1/decision HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"label\"")
        .unwrap();
    assert!(
        closed_within(&mut s, Duration::from_secs(6)),
        "a stalled body kept the connection open"
    );
}

#[test]
fn l3_open_connections_are_capped_and_a_slot_frees_when_one_closes() {
    let (_srv, port) = start("l3", &[("PLATINUM_MAX_CONNECTIONS", "2")], None);
    // two idle connections take both slots
    let a = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let _b = TcpStream::connect(("127.0.0.1", port)).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let started = Instant::now();
    assert!(
        !healthy(port),
        "a third connection was served while two held both slots"
    );
    assert!(started.elapsed() >= Duration::from_secs(1));
    drop(a);
    let mut served = false;
    for _ in 0..40 {
        if healthy(port) {
            served = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(served, "no connection was served after a slot was freed");
}

#[test]
fn l4_with_no_bind_setting_the_server_listens_on_loopback_only() {
    let d = node("l4");
    let mut got = (String::new(), 0);
    for _ in 0..10 {
        let port = free_port();
        let child = Command::new(env!("CARGO_BIN_EXE_entropa-platinum"))
            .args(["serve", d.to_str().unwrap()])
            .env("PORT", port.to_string())
            .env_remove("BIND")
            .env_remove("ENTROPA_GCP_KMS_KEY")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut srv = Server(child);
        got = (first_line(&mut srv), port);
        // another server got the port between picking it and binding it: take another one
        if got.0 != "error: cannot bind" {
            break;
        }
    }
    let (line, port) = got;
    assert_eq!(line, format!("listening on 127.0.0.1:{port}"));
}

#[test]
fn l5_the_deploy_script_sets_bind_to_all_interfaces_itself() {
    let script = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/deploy-platinum.sh"
    ))
    .unwrap();
    let line = script
        .lines()
        .find(|l| l.contains("--set-env-vars"))
        .expect("the deploy script sets its settings");
    assert!(line.contains("BIND=0.0.0.0"), "{line}");
}
