//! A last line cut off mid-write (a crash or a full disk; no newline at the end of the file) is repaired when a WRITER opens the
//! store, under these rules: only the last line, only when it has no newline, and only when no checkpoint counts it; the cut bytes
//! are first saved to a side file in the ledger directory (`<file>.partial-<n>`), then the file is truncated to its last newline.
//! Opening read-only and reading the raw ledger stay strict (they refuse the cut line), and anything else is refused untouched.
//! Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::transparency_log::{Checkpoint, TransparencyLog};
use entropa_core::Probe;
use entropa_ledger::{read_raw, FileStore, LedgerStore};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!("torn-tail-{tag}-{}-{n}", std::process::id()))
}
fn rec(i: usize) -> Vec<u8> {
    format!("record-{i}").into_bytes()
}
fn cp(n: usize) -> Checkpoint {
    let mut log = TransparencyLog::new();
    for i in 0..n {
        log.append(&rec(i));
    }
    log.checkpoint(
        &Probe::from_signing_key_hex(&hex::encode([4u8; 32])).unwrap(),
        100 + n as u64,
    )
}
/// A store with `n` records and one checkpoint over them, closed.
fn ledger(tag: &str, n: usize) -> PathBuf {
    let d = dir(tag);
    let mut s = FileStore::open(&d).unwrap();
    for i in 0..n {
        s.append(&rec(i)).unwrap();
    }
    s.put_checkpoint(&cp(n)).unwrap();
    d
}
fn add(d: &Path, file: &str, bytes: &[u8]) {
    std::fs::OpenOptions::new()
        .append(true)
        .open(d.join(file))
        .unwrap()
        .write_all(bytes)
        .unwrap();
}
fn side_files(d: &Path, file: &str) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(d)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(&format!("{file}.partial-"))
        })
        .map(|e| {
            (
                e.file_name().to_string_lossy().to_string(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    v.sort();
    v
}
fn snapshot(d: &Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(d)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.path().is_file())
        .map(|e| {
            (
                e.file_name().to_string_lossy().to_string(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    v.sort();
    v
}

#[test]
fn r1_a_cut_last_record_line_is_saved_aside_then_dropped_and_the_store_takes_the_next_append() {
    let d = ledger("r1", 2);
    let before = std::fs::read(d.join("records.log")).unwrap();
    add(&d, "records.log", b"7265636f");
    let mut s = FileStore::open(&d)
        .unwrap_or_else(|e| panic!("the writer did not repair the cut line: {e:?}"));
    assert_eq!(
        side_files(&d, "records.log"),
        vec![("records.log.partial-1".to_string(), b"7265636f".to_vec())]
    );
    assert_eq!(
        std::fs::read(d.join("records.log")).unwrap(),
        before,
        "only the cut bytes were dropped"
    );
    assert_eq!(s.len(), 2);
    s.append(&rec(2)).unwrap();
    s.put_checkpoint(&cp(3)).unwrap();
    drop(s);
    assert_eq!(FileStore::open(&d).unwrap().len(), 3);
}

#[test]
fn r2_a_cut_last_checkpoint_line_is_saved_aside_then_dropped() {
    let d = ledger("r2", 2);
    let before = std::fs::read(d.join("checkpoints.log")).unwrap();
    add(&d, "checkpoints.log", br#"{"root":"ab"#);
    let mut s = FileStore::open(&d)
        .unwrap_or_else(|e| panic!("the writer did not repair the cut line: {e:?}"));
    assert_eq!(
        side_files(&d, "checkpoints.log"),
        vec![(
            "checkpoints.log.partial-1".to_string(),
            br#"{"root":"ab"#.to_vec()
        )]
    );
    assert_eq!(std::fs::read(d.join("checkpoints.log")).unwrap(), before);
    assert_eq!(s.checkpoints().len(), 1);
    s.append(&rec(2)).unwrap();
    s.put_checkpoint(&cp(3)).unwrap();
}

#[test]
fn r3_reading_stays_strict_a_read_only_open_and_the_raw_reader_refuse_the_cut_line_and_change_nothing(
) {
    let d = ledger("r3", 2);
    add(&d, "records.log", b"7265");
    let snap = snapshot(&d);
    assert!(
        FileStore::open_read_only(&d).is_err(),
        "a read-only open took a cut line"
    );
    assert!(read_raw(&d).is_err(), "the raw reader took a cut line");
    assert_eq!(snapshot(&d), snap, "reading changed the files");
}

#[test]
fn r4_a_ledger_whose_lines_are_whole_is_never_touched() {
    let d = ledger("r4", 3);
    let snap = snapshot(&d);
    drop(FileStore::open(&d).unwrap());
    let after: Vec<(String, Vec<u8>)> = snapshot(&d)
        .into_iter()
        .filter(|(n, _)| n != ".lock")
        .collect();
    assert_eq!(
        after,
        snap.into_iter()
            .filter(|(n, _)| n != ".lock")
            .collect::<Vec<_>>()
    );
}

#[test]
fn r5_a_cut_record_line_that_a_checkpoint_counts_is_refused_untouched() {
    // three records under a checkpoint of size 3, then the third record line is cut: an acknowledged record was damaged
    let d = ledger("r5", 3);
    let full = std::fs::read(d.join("records.log")).unwrap();
    let second_end = full
        .iter()
        .enumerate()
        .filter(|(_, b)| **b == b'\n')
        .nth(1)
        .unwrap()
        .0
        + 1;
    std::fs::write(d.join("records.log"), &full[..second_end + 6]).unwrap();
    let snap = snapshot(&d);
    assert!(
        FileStore::open(&d).is_err(),
        "a cut line that a checkpoint counts was repaired"
    );
    assert_eq!(snapshot(&d), snap, "the refused ledger was changed");
}

#[test]
fn r6_a_second_repair_keeps_the_first_side_file() {
    let d = ledger("r6", 1);
    add(&d, "records.log", b"aa");
    drop(FileStore::open(&d).unwrap());
    add(&d, "records.log", b"bbbb");
    drop(FileStore::open(&d).unwrap());
    assert_eq!(
        side_files(&d, "records.log"),
        vec![
            ("records.log.partial-1".to_string(), b"aa".to_vec()),
            ("records.log.partial-2".to_string(), b"bbbb".to_vec())
        ]
    );
}
