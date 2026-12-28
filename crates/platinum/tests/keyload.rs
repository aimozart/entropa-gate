//! Key loading: the key file is opened once without following a link, checked on the open file (a regular file, owner-only
//! mode), and a running server loads its keys once at start. Unix only. Synthetic keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[cfg(unix)]
use entropa_platinum::{init, load_probe_for, Ledger};
#[cfg(unix)]
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::net::TcpStream;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::{Child, Command, Stdio};
#[cfg(unix)]
use std::time::Duration;

/// Makes every temporary directory name of this process unique, also for two calls in one clock tick.
#[cfg(unix)]
static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(unix)]
fn node(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "keyload-{tag}-{}-{nanos}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    init(&d).unwrap();
    d
}

/// Load the decisions key in a thread; None if it did not answer within 5 seconds (a load that blocks).
#[cfg(unix)]
fn load_within(dir: &Path) -> Option<bool> {
    let d = dir.to_path_buf();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(load_probe_for(&d, Ledger::Decisions).is_ok());
    });
    rx.recv_timeout(Duration::from_secs(5)).ok()
}

#[cfg(unix)]
#[test]
#[cfg(unix)]
fn k1_a_key_path_that_is_a_link_is_refused_even_to_an_owner_only_file() {
    let d = node("k1");
    let key = d.join("decisions.key");
    let real = d.join("real-decisions.key");
    std::fs::rename(&key, &real).unwrap();
    std::os::unix::fs::symlink(&real, &key).unwrap();
    assert_eq!(
        std::fs::metadata(&real).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(load_within(&d), Some(false), "a linked key file was loaded");
}

#[cfg(unix)]
#[test]
#[cfg(unix)]
fn k2_a_key_path_that_is_not_a_regular_file_is_refused_without_blocking() {
    let d = node("k2");
    let key = d.join("decisions.key");
    std::fs::rename(&key, d.join("moved.key")).unwrap();
    assert!(Command::new("mkfifo")
        .args(["-m", "600"])
        .arg(&key)
        .status()
        .unwrap()
        .success());
    assert_eq!(
        load_within(&d),
        Some(false),
        "a FIFO was loaded, or the load blocked"
    );
}

#[cfg(unix)]
#[test]
#[cfg(unix)]
fn k3_a_regular_owner_only_key_still_loads_and_a_group_readable_one_does_not() {
    let d = node("k3");
    assert_eq!(load_within(&d), Some(true));
    std::fs::set_permissions(
        d.join("decisions.key"),
        std::fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    assert_eq!(load_within(&d), Some(false));
}

#[cfg(unix)]
struct Server(Child);
#[cfg(unix)]
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(unix)]
fn http(port: u16, method: &str, path: &str, body: &str) -> Option<(u16, String)> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .ok()?;
    let mut out = String::new();
    s.read_to_string(&mut out).ok()?;
    let code = out.get(9..12)?.parse().ok()?;
    let body = out
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Some((code, body))
}

#[cfg(unix)]
const REQ: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"run-1","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;

#[cfg(unix)]
#[test]
#[cfg(unix)]
fn k4_a_running_server_keeps_the_key_it_loaded_at_start() {
    let d = node("k4");
    let mut child = Command::new(env!("CARGO_BIN_EXE_entropa-platinum"))
        .args(["serve", d.to_str().unwrap()])
        // port 0: the server gets a free port by binding it, so no other test can have it
        .env("PORT", "0")
        .env("BIND", "127.0.0.1")
        .env_remove("ENTROPA_GCP_KMS_KEY")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let srv = Server(child);
    let mut line = String::new();
    stderr.read_line(&mut line).unwrap();
    // read on, so that the server is never stopped by a full or closed pipe
    std::thread::spawn(move || std::io::copy(&mut stderr, &mut std::io::sink()));
    let port: u16 = line
        .trim()
        .strip_prefix("listening on 127.0.0.1:")
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("server did not start: {line}"));
    let mut started = None;
    for _ in 0..100 {
        if let Some((200, key)) = http(port, "GET", "/v1/pubkey", "") {
            started = Some((srv, port, key));
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let (_srv, port, key) = started.expect("server did not start");
    // the key file goes away after start: the server keeps signing with the key it loaded
    std::fs::rename(d.join("decisions.key"), d.join("moved-away.key")).unwrap();
    assert_eq!(
        http(port, "GET", "/v1/pubkey", "").map(|(c, k)| (c, k.trim().to_string())),
        Some((200, key.trim().to_string()))
    );
    let (code, body) = http(port, "POST", "/v1/decision", REQ).unwrap();
    assert_eq!(code, 200, "{body}");
}
