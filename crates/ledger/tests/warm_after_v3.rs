//! After a v3 head no writer adds an older checkpoint: not the file store, not the memory store, not the warm writer. A
//! refused call leaves the file as it was. Fixed test seeds; synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::anchor::{sign_v2, sign_v3};
use entropa_core::merkle::{self, Hash};
use entropa_core::transparency_log::TransparencyLog;
use entropa_core::Probe;
use entropa_ledger::{FileStore, LedgerError, LedgerStore, MemoryStore, WarmWriter};
use std::path::PathBuf;

const LOG: Hash = [0x3c; 32];
const V1_AFTER: &str = "a v1 checkpoint cannot follow a v2 or v3 checkpoint";
const V2_AFTER: &str = "a v2 checkpoint cannot follow a v3 checkpoint";

fn probe() -> Probe {
    Probe::from_signing_key_hex(&hex::encode([6u8; 32])).unwrap()
}
fn rec(i: usize) -> Vec<u8> {
    format!("record-{i}").into_bytes()
}
fn root(n: usize) -> Hash {
    merkle::root(
        &(0..n)
            .map(|i| merkle::leaf_hash(&rec(i)))
            .collect::<Vec<_>>(),
    )
    .unwrap()
}
fn v3_line() -> String {
    let cp = sign_v3(&probe(), &LOG, "decisions", 1, &[0; 32], &root(3), 3, 100).unwrap();
    serde_json::to_string(&cp).unwrap()
}

/// A file ledger of three records whose head is a v3 checkpoint.
fn ledger(tag: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("warm-v3-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    {
        let mut s = FileStore::open(&d).unwrap();
        for i in 0..3 {
            s.append(&rec(i)).unwrap();
        }
    }
    std::fs::write(d.join("checkpoints.log"), format!("{}\n", v3_line())).unwrap();
    std::fs::write(
        d.join("ledger.id"),
        format!(
            r#"{{"log_id":"{}","role":"decisions","format":3}}"#,
            hex::encode(LOG)
        ),
    )
    .unwrap();
    d
}
fn older() -> (
    entropa_core::transparency_log::Checkpoint,
    entropa_core::anchor::CheckpointV2,
) {
    let mut t = TransparencyLog::new();
    for i in 0..3 {
        t.append(&rec(i));
    }
    let v1 = t.checkpoint(&probe(), 200);
    let v2 = sign_v2(&probe(), 1, &[0; 32], &root(3), 3, 200).unwrap();
    (v1, v2)
}
fn refused(r: Result<(), LedgerError>, why: &str) {
    assert_eq!(r, Err(LedgerError::Invalid(why.to_string())));
}
fn warm(tag: &str) -> (PathBuf, WarmWriter, Vec<u8>) {
    let d = ledger(tag);
    let w = FileStore::open(&d).unwrap().into_warm().unwrap();
    let before = std::fs::read(d.join("checkpoints.log")).unwrap();
    (d, w, before)
}

#[test]
fn wv1_the_warm_writer_refuses_a_v1_checkpoint_after_a_v3_one() {
    let (d, mut w, before) = warm("wv1");
    refused(w.put_checkpoint(&older().0), V1_AFTER);
    assert_eq!(std::fs::read(d.join("checkpoints.log")).unwrap(), before);
    drop(w);
    assert!(FileStore::open_read_only(&d).is_ok());
}

#[test]
fn wv2_the_warm_writer_refuses_a_v2_checkpoint_after_a_v3_one() {
    let (d, mut w, before) = warm("wv2");
    refused(w.put_checkpoint_v2(&older().1), V2_AFTER);
    assert_eq!(std::fs::read(d.join("checkpoints.log")).unwrap(), before);
    drop(w);
    assert!(FileStore::open_read_only(&d).is_ok());
}

#[test]
fn wv3_the_file_store_refuses_both_after_a_v3_one() {
    let d = ledger("wv3");
    let before = std::fs::read(d.join("checkpoints.log")).unwrap();
    let mut s = FileStore::open(&d).unwrap();
    refused(s.put_checkpoint(&older().0), V1_AFTER);
    refused(s.put_checkpoint_v2(&older().1), V2_AFTER);
    assert_eq!(std::fs::read(d.join("checkpoints.log")).unwrap(), before);
}

#[test]
fn wv4_the_memory_store_refuses_both_after_a_v3_one() {
    let d = ledger("wv4");
    let records = std::fs::read(d.join("records.log")).unwrap();
    let checkpoints = std::fs::read(d.join("checkpoints.log")).unwrap();
    let header = std::fs::read(d.join("ledger.id")).unwrap();
    let mut s = MemoryStore::from_ledger_bytes(&records, &checkpoints, b"", Some(&header)).unwrap();
    refused(s.put_checkpoint(&older().0), V1_AFTER);
    refused(s.put_checkpoint_v2(&older().1), V2_AFTER);
    assert_eq!(s.any_checkpoints().len(), 1);
}
