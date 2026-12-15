//! A record the node wrote but never acknowledged (the writer died between the record line and its checkpoint) is set aside by
//! the next append, which says so in its receipt; verifying stays strict and refuses such a ledger until a writer has opened it.
//! Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_ledger::{FileStore, Kind, LedgerStore};
use entropa_nodecore::{append, append_v2, decision_fields, verify_ledger};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!(
        "nodecore-uncovered-{tag}-{}-{n}",
        std::process::id()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn probe() -> Probe {
    Probe::from_signing_key_hex(&format!("{:02x}", 12u8).repeat(32)).unwrap()
}
fn req(n: u64) -> String {
    format!(
        r#"{{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic question {n}","output":"SELECT {n}","run_id":"run-uncovered-{n}","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":{n},"output_tokens":4,"cost_micro_usd":9,"ts":{}}}"#,
        1_800_000_000 + n
    )
}
fn verify(d: &Path) -> Result<String, String> {
    let p = probe();
    verify_ledger(
        d,
        "ledger",
        |k| k == Kind::PlatinumDecision,
        &p.pubkey_hex(),
    )
    .map_err(|e| format!("{e:?}"))
}

/// A ledger with `acked` acknowledged appends, then one record line written without its checkpoint (as a crash leaves it).
fn crashed(tag: &str, acked: u64) -> PathBuf {
    let d = dir(tag);
    let p = probe();
    for n in 0..acked {
        append(
            &d,
            "ledger",
            &p,
            &decision_fields(&req(n), &p.pubkey_hex()).unwrap(),
        )
        .unwrap();
    }
    let mut s = FileStore::open(&d.join("ledger")).unwrap();
    s.append(b"written-but-never-acknowledged").unwrap();
    d
}

#[test]
fn n1_the_next_append_sets_the_unacknowledged_record_aside_and_says_so() {
    let d = crashed("n1", 2);
    assert!(verify(&d).is_err(), "verify accepted an uncovered record");
    let p = probe();
    let r = append(
        &d,
        "ledger",
        &p,
        &decision_fields(&req(2), &p.pubkey_hex()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        r.index, 2,
        "the new record takes the place of the set-aside one"
    );
    assert_eq!(r.set_aside.len(), 1, "{:?}", r.set_aside);
    assert!(r.set_aside[0].contains("1 record"), "{:?}", r.set_aside);
    assert_eq!(verify(&d).unwrap(), "OK records=3 checkpoints=3");
    assert!(d.join("ledger/records.log.uncovered-1").exists());
    // a clean append sets nothing aside
    let r = append(
        &d,
        "ledger",
        &p,
        &decision_fields(&req(3), &p.pubkey_hex()).unwrap(),
    )
    .unwrap();
    assert!(r.set_aside.is_empty(), "{:?}", r.set_aside);
}

#[test]
fn n2_the_v2_append_does_the_same() {
    let d = crashed("n2", 1);
    let p = probe();
    let r = append_v2(
        &d,
        "ledger",
        &p,
        &decision_fields(&req(1), &p.pubkey_hex()).unwrap(),
    )
    .unwrap();
    assert_eq!(r.index, 1);
    assert_eq!(r.set_aside.len(), 1, "{:?}", r.set_aside);
    assert!(verify(&d).is_ok(), "{:?}", verify(&d));
}

#[test]
fn n3_verifying_never_sets_anything_aside() {
    let d = crashed("n3", 2);
    for _ in 0..2 {
        assert!(verify(&d).is_err());
    }
    assert!(!d.join("ledger/records.log.uncovered-1").exists());
}
