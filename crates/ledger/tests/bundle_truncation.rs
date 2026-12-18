//! A bundle must hold every record its signed head covers: one with records (and their receipts) taken off the end, or
//! with none at all, does not verify. Each remaining receipt still proves its own record against the head, so only the
//! count against the head's size can tell. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_ledger::*;
use serde_json::Value;

/// The bundle with its last `k` records and receipts removed (everything else, the signed head included, unchanged).
fn without_last(bundle: &str, k: usize) -> String {
    let mut v: Value = serde_json::from_str(bundle).unwrap();
    for key in ["records", "receipts"] {
        let a = v[key].as_array_mut().unwrap();
        let n = a.len();
        a.truncate(n - k);
    }
    v.to_string()
}

#[test]
fn bt1_the_untouched_bundle_still_verifies() {
    let (_, _, _, bundle) = run_mem(31, 6);
    let r = verify_bundle(&bundle).unwrap();
    let head = serde_json::from_str::<Value>(&bundle).unwrap()["head"]["size"]
        .as_u64()
        .unwrap();
    assert_eq!(r.records as u64, head);
}

#[test]
fn bt2_records_taken_off_the_end_do_not_verify() {
    let (_, _, _, bundle) = run_mem(31, 6);
    let n = serde_json::from_str::<Value>(&bundle).unwrap()["records"]
        .as_array()
        .unwrap()
        .len();
    assert!(n >= 5, "the fixture has {n} records");
    for k in [1, 5, n] {
        match verify_bundle(&without_last(&bundle, k)) {
            Err(LedgerError::Verify(_)) => {}
            other => panic!("{k} of {n} records removed: {other:?}"),
        }
    }
}

#[test]
fn bt3_a_record_removed_without_its_receipt_does_not_verify() {
    let (_, _, _, bundle) = run_mem(31, 6);
    let mut v: Value = serde_json::from_str(&bundle).unwrap();
    v["records"].as_array_mut().unwrap().pop();
    assert!(verify_bundle(&v.to_string()).is_err());
}
