//! A checkpoint write that fails half way leaves the writer unusable until it is opened again. Synthetic data only.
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
fn pc1_after_a_failed_checkpoint_write_every_later_write_is_refused_and_reads_go_on() {
    entropa_ledger::faults::arm("short-checkpoint", 1);
    let d = dir("pc1");
    let mut s = FileStore::open(&d).unwrap();
    s.append(&rec(0)).unwrap();
    assert!(
        s.put_checkpoint(&cp(1)).is_err(),
        "the fault point did not fail the write"
    );
    assert!(
        s.append(&rec(1)).is_err(),
        "a record was appended after a failed write"
    );
    assert!(
        s.put_checkpoint(&cp(1)).is_err(),
        "a checkpoint was written after a failed write on the same handle"
    );
    assert_eq!(s.record(0), Some(rec(0)));
    assert!(s.checkpoints().is_empty());
}
