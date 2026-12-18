//! Records a writer wrote but no checkpoint covers (a crash between the record line and its checkpoint) can be set aside by a
//! writer: their bytes are saved to `records.log.uncovered-<n>` first, then they are dropped. A record a checkpoint covers is
//! never set aside, and a read-only store never changes. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_core::transparency_log::TransparencyLog;
use entropa_core::Probe;
use entropa_ledger::*;
use std::fs;
use std::path::Path;

fn records(n: usize) -> Vec<Vec<u8>> {
    (0..n).map(|i| format!("rec-{i}").into_bytes()).collect()
}

/// A store with `n` records of which the first `covered` are covered by a checkpoint (none when `covered` is 0).
fn store(name: &str, n: usize, covered: usize) -> std::path::PathBuf {
    let d = tmpdir(name);
    let recs = records(n);
    let probe = Probe::spawn();
    let mut s = must(FileStore::open(&d));
    let mut log = TransparencyLog::new();
    for (i, r) in recs.iter().enumerate() {
        must(s.append(r));
        log.append(r);
        if i + 1 == covered {
            must(s.put_checkpoint(&log.checkpoint(&probe, START)));
        }
    }
    d
}

fn snapshot(d: &Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = fs::read_dir(d)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().to_string_lossy().into_owned(),
                fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    v.sort();
    v
}

fn lines_after(d: &Path, keep: usize) -> Vec<u8> {
    let text = fs::read_to_string(d.join("records.log")).unwrap();
    text.lines()
        .skip(keep)
        .map(|l| format!("{l}\n"))
        .collect::<String>()
        .into_bytes()
}

#[test]
fn u1_records_after_the_last_checkpoint_are_saved_aside_first_then_dropped() {
    let d = store("u1", 4, 2);
    let tail = lines_after(&d, 2);
    let checkpoints = fs::read(d.join("checkpoints.log")).unwrap();
    let mut s = must(FileStore::open(&d));
    let line = must(s.set_aside_records_after(2)).expect("two records were set aside");
    assert!(line.contains("2 record"), "{line}");
    assert!(line.contains("records.log.uncovered-1"), "{line}");
    assert_eq!(s.len(), 2);
    assert_eq!(fs::read(d.join("records.log.uncovered-1")).unwrap(), tail);
    assert_eq!(
        fs::read(d.join("checkpoints.log")).unwrap(),
        checkpoints,
        "a checkpoint was touched"
    );
    must(s.append(b"next"));
    drop(s);
    let s = must(FileStore::open(&d));
    assert_eq!(s.len(), 3);
}

#[test]
fn u2_hostile_a_record_a_checkpoint_covers_is_never_set_aside() {
    let d = store("u2", 4, 3);
    let before = snapshot(&d);
    let mut s = must(FileStore::open(&d));
    for keep in [0, 1, 2] {
        assert!(
            s.set_aside_records_after(keep).is_err(),
            "keep {keep}: a covered record was set aside"
        );
    }
    assert_eq!(s.len(), 4);
    drop(s);
    assert_eq!(snapshot(&d), before, "the store changed");
}

#[test]
fn u3_with_nothing_uncovered_nothing_changes() {
    let d = store("u3", 3, 3);
    let before = snapshot(&d);
    let mut s = must(FileStore::open(&d));
    assert_eq!(must(s.set_aside_records_after(3)), None);
    assert_eq!(must(s.set_aside_records_after(7)), None);
    drop(s);
    assert_eq!(snapshot(&d), before);
}

#[test]
fn u4_a_read_only_store_refuses_and_changes_nothing() {
    let d = store("u4", 4, 2);
    let before = snapshot(&d);
    let mut s = must(FileStore::open_read_only(&d));
    assert!(s.set_aside_records_after(2).is_err());
    assert_eq!(s.len(), 4);
    drop(s);
    assert_eq!(snapshot(&d), before);
}

#[test]
fn u5_a_second_set_aside_keeps_the_first() {
    let d = store("u5", 3, 1);
    let first = lines_after(&d, 1);
    let mut s = must(FileStore::open(&d));
    must(s.set_aside_records_after(1));
    must(s.append(b"again-1"));
    must(s.append(b"again-2"));
    let second = lines_after(&d, 1);
    must(s.set_aside_records_after(1));
    assert_eq!(fs::read(d.join("records.log.uncovered-1")).unwrap(), first);
    assert_eq!(fs::read(d.join("records.log.uncovered-2")).unwrap(), second);
    assert_eq!(s.len(), 1);
}

#[test]
fn u6_with_no_checkpoint_at_all_every_record_is_uncovered() {
    let d = store("u6", 2, 0);
    let all = fs::read(d.join("records.log")).unwrap();
    let mut s = must(FileStore::open(&d));
    let line = must(s.set_aside_records_after(0)).expect("two records were set aside");
    assert!(line.contains("2 record"), "{line}");
    assert_eq!(s.len(), 0);
    assert_eq!(fs::read(d.join("records.log.uncovered-1")).unwrap(), all);
}
