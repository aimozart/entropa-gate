//! The store never writes what it would refuse to read back: a checkpoint the reader rejects (here a number above 2^53 - 1) is
//! refused at the write, nothing is written, and the store still opens and takes valid appends. v1 and v2. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::anchor::{sign_v2, CheckpointV2};
use entropa_core::merkle;
use entropa_core::transparency_log::{Checkpoint, TransparencyLog};
use entropa_core::Probe;
use entropa_ledger::{FileStore, LedgerStore};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);
const MAX_SAFE: u64 = (1 << 53) - 1;

fn probe() -> Probe {
    Probe::from_signing_key_hex(&hex::encode([8u8; 32])).unwrap()
}
fn dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!("write-read-agree-{tag}-{}-{n}", std::process::id()))
}
fn rec(i: usize) -> Vec<u8> {
    format!("record-{i}").into_bytes()
}
fn v1(n: usize, ts: u64) -> Checkpoint {
    let mut log = TransparencyLog::new();
    for i in 0..n {
        log.append(&rec(i));
    }
    log.checkpoint(&probe(), ts)
}
fn v2(n: usize, ts: u64) -> CheckpointV2 {
    let leaves: Vec<merkle::Hash> = (0..n).map(|i| merkle::leaf_hash(&rec(i))).collect();
    sign_v2(
        &probe(),
        1,
        &[0u8; 32],
        &merkle::root(&leaves).unwrap(),
        n,
        ts,
    )
    .unwrap()
}

/// Write 2 records, try `bad`, then reopen and put `good`; the bad one must be refused and leave no trace.
fn check(
    tag: &str,
    bad: &dyn Fn(&mut FileStore) -> Result<(), entropa_ledger::LedgerError>,
    good: &dyn Fn(&mut FileStore) -> Result<(), entropa_ledger::LedgerError>,
) {
    let d = dir(tag);
    {
        let mut s = FileStore::open(&d).unwrap();
        s.append(&rec(0)).unwrap();
        s.append(&rec(1)).unwrap();
        assert!(
            bad(&mut s).is_err(),
            "{tag}: the store wrote a checkpoint it cannot read back"
        );
    }
    let mut s =
        FileStore::open(&d).unwrap_or_else(|e| panic!("{tag}: the store no longer opens: {e:?}"));
    assert!(
        s.checkpoints().is_empty() && s.any_checkpoints().is_empty(),
        "{tag}: something was written"
    );
    good(&mut s).unwrap_or_else(|e| {
        panic!("{tag}: a valid checkpoint was refused after the bad one: {e:?}")
    });
    drop(s);
    FileStore::open(&d).unwrap_or_else(|e| panic!("{tag}: the store does not reopen: {e:?}"));
}

#[test]
fn w1_a_v1_checkpoint_time_above_2_53_is_refused_at_the_write() {
    for ts in [MAX_SAFE + 1, u64::MAX] {
        check("w1", &|s| s.put_checkpoint(&v1(2, ts)), &|s| {
            s.put_checkpoint(&v1(2, MAX_SAFE))
        });
    }
}

#[test]
fn w2_a_v2_checkpoint_time_above_2_53_is_refused_at_the_write() {
    for ts in [MAX_SAFE + 1, u64::MAX] {
        check("w2", &|s| s.put_checkpoint_v2(&v2(2, ts)), &|s| {
            s.put_checkpoint_v2(&v2(2, MAX_SAFE))
        });
    }
}
