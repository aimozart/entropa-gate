//! A record write that fails half way (a disk that fills up) leaves the writer unusable until it is opened again: every later
//! write is refused, so no later line can be joined to the partial bytes, while reads go on. Synthetic data only.
#![cfg(feature = "faults")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::transparency_log::{Checkpoint, TransparencyLog};
use entropa_core::Probe;
use entropa_ledger::{FileStore, LedgerStore};
use std::path::PathBuf;

fn dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!("poison-{tag}-{}-{nanos}", std::process::id()))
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

#[test]
fn pr1_after_a_failed_record_write_every_later_write_is_refused_and_reads_go_on() {
    entropa_ledger::faults::arm("short-record", 2);
    let d = dir("pr1");
    let mut s = FileStore::open(&d).unwrap();
    s.append(&rec(0)).unwrap();
    assert!(
        s.append(&rec(1)).is_err(),
        "the fault point did not fail the write"
    );
    assert!(
        s.append(&rec(2)).is_err(),
        "a record was appended after a failed write on the same handle"
    );
    assert!(
        s.put_checkpoint(&cp(1)).is_err(),
        "a checkpoint was written after a failed write"
    );
    // reads go on
    assert_eq!(s.len(), 1);
    assert_eq!(s.record(0), Some(rec(0)));
    drop(s);
    // a fresh open repairs the cut line and works
    let mut again = FileStore::open(&d).unwrap();
    assert_eq!(again.len(), 1);
    again.append(&rec(1)).unwrap();
    again.put_checkpoint(&cp(2)).unwrap();
    assert_eq!(FileStore::open_read_only(&d).unwrap().len(), 2);
}
