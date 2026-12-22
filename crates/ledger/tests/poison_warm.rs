//! A warm writer whose record write fails half way refuses every later write until it is made again from a full open.
//! Synthetic data only.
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
fn pw1_a_warm_writer_refuses_every_write_after_a_failed_one() {
    // the third record write fails: record 0 (full open), record 1 (warm), then record 2
    entropa_ledger::faults::arm("short-record", 3);
    let d = dir("pw1");
    let mut s = FileStore::open(&d).unwrap();
    s.append(&rec(0)).unwrap();
    s.put_checkpoint(&cp(1)).unwrap();
    let mut w = s.into_warm().unwrap();
    w.append(&rec(1)).unwrap();
    assert!(
        w.append(&rec(2)).is_err(),
        "the fault point did not fail the write"
    );
    assert!(
        w.append(&rec(3)).is_err(),
        "a record was appended after a failed write on the same warm writer"
    );
    assert!(
        w.put_checkpoint(&cp(2)).is_err(),
        "a checkpoint was written after a failed write"
    );
    assert_eq!(w.len(), 2);
}
