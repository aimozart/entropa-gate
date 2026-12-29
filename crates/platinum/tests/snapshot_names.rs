//! A server that cannot copy a ledger names only the ledger's own files in its answer; the name of any other entry stands in the
//! server's log, on one line and with its control characters escaped. Synthetic keys and loopback only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Server {
    child: Child,
    port: u16,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn node(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("names-{tag}-{}-{nanos}", std::process::id()));
    entropa_platinum::init(&d).unwrap();
    std::fs::create_dir_all(d.join("ledger")).unwrap();
    d
}

/// The answer to one verify of the node `d` by the real server, and all that the server wrote to its log.
fn verify(d: &Path) -> (String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_entropa-platinum"))
        .args(["serve", d.to_str().unwrap()])
        .env("PORT", "0")
        .env("BIND", "127.0.0.1")
        .env_remove("ENTROPA_GCP_KMS_KEY")
        .env_remove("PLATINUM_LEASE_BUCKET")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let mut srv = Server { child, port: 0 };
    let mut first = String::new();
    stderr.read_line(&mut first).unwrap();
    srv.port = first
        .trim()
        .strip_prefix("listening on 127.0.0.1:")
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("the server did not start: {first}"));
    let mut s = TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    s.write_all(b"GET /v1/verify HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut answer = String::new();
    s.read_to_string(&mut answer).unwrap();
    drop(srv);
    let mut log = String::new();
    stderr.read_to_string(&mut log).unwrap();
    (answer, log)
}
fn body(answer: &str) -> &str {
    answer.split_once("\r\n\r\n").unwrap().1
}

// Unix only: makes a symbolic link with control characters in its name
#[cfg(unix)]
#[test]
fn nm1_the_answer_does_not_carry_the_name_of_an_entry_that_is_not_the_ledgers_own() {
    let d = node("nm1");
    let name = "x\nforged line\u{1b}[31m<script>alert(1)</script>".replace('/', "_");
    std::os::unix::fs::symlink("nowhere", d.join("ledger").join(&name)).unwrap();
    let (answer, log) = verify(&d);
    assert!(answer.starts_with("HTTP/1.1 409"), "{answer}");
    assert_eq!(
        body(&answer),
        "cannot take a snapshot: an entry that is not a plain file"
    );
    // the log names it, on one line, with nothing a terminal acts on
    let lines: Vec<&str> = log.lines().filter(|l| l.contains("forged line")).collect();
    assert_eq!(lines.len(), 1, "{log:?}");
    assert!(
        lines[0].contains(r"x\nforged line\u{1b}[31m<script>"),
        "{log:?}"
    );
    assert!(!log.contains('\u{1b}'), "{log:?}");
}

// Unix only: makes a symbolic link
#[cfg(unix)]
#[test]
fn nm2_the_answer_names_an_entry_that_is_one_of_the_ledgers_own_files() {
    let d = node("nm2");
    std::os::unix::fs::symlink("nowhere", d.join("ledger/records.log")).unwrap();
    let (answer, _) = verify(&d);
    assert!(answer.starts_with("HTTP/1.1 409"), "{answer}");
    assert_eq!(
        body(&answer),
        "cannot take a snapshot: records.log is not a plain file"
    );
}
