//! The exported log file is opened once and checked on the open handle: it must be a regular file, and the limit is
//! applied to the bytes actually read, not to a size looked up beforehand. All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_mcp::{read_export, ExportReadError};
use std::path::PathBuf;

/// Makes every temporary directory name of this process unique, also for two calls in one clock tick.
static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn tmp(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "xr-{name}-{}-{nanos}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A file whose size reads as 0 but that holds more than the limit: the limit must count what is read.
#[cfg(target_os = "linux")]
#[test]
fn xr1_a_file_whose_size_reads_as_zero_is_still_held_to_the_limit() {
    let p = std::path::Path::new("/proc/self/status");
    assert_eq!(
        std::fs::metadata(p).unwrap().len(),
        0,
        "setup: size reads as 0"
    );
    assert!(
        std::fs::read(p).unwrap().len() > 64,
        "setup: holds more than 64 bytes"
    );
    assert_eq!(read_export(p, 64), Err(ExportReadError::TooLarge));
}

#[cfg(unix)]
#[test]
fn xr2_a_device_is_not_a_regular_file() {
    assert_eq!(
        read_export(std::path::Path::new("/dev/null"), 1024),
        Err(ExportReadError::NotRegular)
    );
}

#[test]
fn xr3_a_directory_is_not_a_regular_file() {
    assert_eq!(
        read_export(&tmp("dir"), 1024),
        Err(ExportReadError::NotRegular)
    );
}

#[test]
fn xr4_a_regular_file_up_to_the_limit_is_read_and_one_byte_more_is_refused() {
    let d = tmp("lim");
    let ok = d.join("ok.json");
    std::fs::write(&ok, "x".repeat(100)).unwrap();
    assert_eq!(read_export(&ok, 100).unwrap(), "x".repeat(100));
    let big = d.join("big.json");
    std::fs::write(&big, "x".repeat(101)).unwrap();
    assert_eq!(read_export(&big, 100), Err(ExportReadError::TooLarge));
    assert_eq!(
        read_export(&d.join("missing.json"), 100),
        Err(ExportReadError::Unreadable)
    );
}

// Unix only: a named pipe is made with mkfifo
#[cfg(unix)]
#[test]
fn a_named_pipe_is_refused_at_once_and_not_waited_on() {
    let p = std::env::temp_dir().join(format!("export-pipe-{}", std::process::id()));
    assert!(std::process::Command::new("mkfifo")
        .arg(&p)
        .status()
        .unwrap()
        .success());
    let (tx, rx) = std::sync::mpsc::channel();
    let q = p.clone();
    std::thread::spawn(move || {
        let _ = tx.send(matches!(
            read_export(&q, 1024),
            Err(ExportReadError::NotRegular)
        ));
    });
    let got = rx.recv_timeout(std::time::Duration::from_secs(5));
    assert_eq!(got, Ok(true), "a named pipe was waited on or read");
}
