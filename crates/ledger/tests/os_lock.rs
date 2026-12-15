//! The writer lock is held by the operating system for the writer's open file, so it ends when the writer ends, however it
//! ends. A lock file left behind by a crash, or by an earlier version, does not block the next writer, and the file itself is
//! never deleted. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_ledger::*;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const CHILD_DIR: &str = "ENTROPA_OS_LOCK_CHILD_DIR";

/// A child process inherits every open descriptor of this process between fork and exec (close-on-exec closes them only at
/// exec), so while a test spawns one, another test's lock can outlive its close for a moment. The test that spawns a child and
/// every test that closes a lock and then takes it again run one at a time.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|p| p.into_inner())
}

/// Hold the OS lock of `dir`'s writer lock file the way another process would (a handle of its own).
fn hold(dir: &Path) -> fs::File {
    fs::create_dir_all(dir).unwrap();
    let f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(".lock"))
        .unwrap();
    f.try_lock().unwrap();
    f
}

#[test]
fn k1_a_lock_file_left_behind_does_not_block_the_next_writer() {
    let d = tmpdir("k1");
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join(".lock"), b"").unwrap(); // left by a crash, or by an earlier version
    let mut s = must(FileStore::open(&d));
    must(s.append(b"rec-0"));
    assert_eq!(s.len(), 1);
}

#[test]
fn k2_a_held_lock_refuses_a_second_writer_in_the_same_process() {
    let _serial = serial();
    let d = tmpdir("k2");
    let first = must(FileStore::open(&d));
    assert!(matches!(
        expect_err(FileStore::open(&d)),
        LedgerError::Io(_)
    ));
    drop(first);
    let _h = hold(&d);
    assert!(matches!(
        expect_err(FileStore::open(&d)),
        LedgerError::Io(_)
    ));
}

#[test]
fn k3_the_lock_file_is_kept_when_a_writer_closes_and_the_next_writer_opens() {
    let _serial = serial();
    let d = tmpdir("k3");
    {
        let mut s = must(FileStore::open(&d));
        must(s.append(b"rec-0"));
    }
    assert!(
        d.join(".lock").exists(),
        "the lock file was deleted: a process waiting on the old file and one making a new file could both write"
    );
    let mut s = must(FileStore::open(&d));
    must(s.append(b"rec-1"));
    assert_eq!(s.len(), 2);
}

/// The child: holds the store open and says so, then waits to be killed. Does nothing in a normal run.
#[test]
fn child_holder() {
    let Some(d) = std::env::var_os(CHILD_DIR) else {
        return;
    };
    let mut s = must(FileStore::open(&PathBuf::from(d)));
    must(s.append(b"from-the-child"));
    println!("HELD");
    std::thread::sleep(std::time::Duration::from_secs(60));
}

#[test]
fn k4_a_writer_killed_while_it_holds_the_store_leaves_it_open_to_the_next_writer() {
    let _serial = serial();
    let d = tmpdir("k4");
    fs::create_dir_all(&d).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "child_holder",
            "--nocapture",
            "--test-threads=1",
            "-q",
        ])
        .env(CHILD_DIR, &d)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    while !line.contains("HELD") {
        line.clear();
        assert!(
            out.read_line(&mut line).unwrap() > 0,
            "the child ended before it held the store"
        );
    }
    // while the child lives, a second writer is refused
    assert!(matches!(
        expect_err(FileStore::open(&d)),
        LedgerError::Io(_)
    ));
    // the child dies without closing anything
    child.kill().unwrap();
    child.wait().unwrap();
    let mut s = must(FileStore::open(&d));
    assert_eq!(s.len(), 1);
    must(s.append(b"after-the-crash"));
    assert_eq!(s.len(), 2);
}

#[test]
fn k5_a_reader_works_while_another_handle_holds_the_lock() {
    let _serial = serial();
    let d = tmpdir("k5");
    {
        let mut s = must(FileStore::open(&d));
        must(s.append(b"rec-0"));
    }
    let _h = hold(&d);
    assert_eq!(must(FileStore::open_read_only(&d)).len(), 1);
}
