//! A bundle names its own log key, so "it verifies" says nothing about WHO signed it unless the key is reported and, when
//! the reader knows which key to expect, pinned. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_ledger::*;
use serde_json::Value;

fn log_fingerprint_of(bundle: &str) -> String {
    serde_json::from_str::<Value>(bundle).unwrap()["log"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn bp1_the_report_names_the_log_key_that_signed_the_bundle() {
    let (_, _, _, bundle) = run_mem(41, 4);
    let r = verify_bundle(&bundle).unwrap();
    assert_eq!(r.log_fingerprint, log_fingerprint_of(&bundle));
    assert_eq!(r.log_fingerprint.len(), 16);
}

#[test]
fn bp2_a_pinned_verify_accepts_its_key_and_refuses_any_other() {
    let (_, _, _, bundle) = run_mem(41, 4);
    let (_, _, _, other) = run_mem(42, 4);
    let fp = log_fingerprint_of(&bundle);
    assert_ne!(
        fp,
        log_fingerprint_of(&other),
        "the two fixtures share a log key"
    );
    assert_eq!(
        verify_bundle_pinned(&bundle, &fp).unwrap(),
        verify_bundle(&bundle).unwrap()
    );
    match verify_bundle_pinned(&other, &fp) {
        Err(LedgerError::Verify(_)) => {}
        r => panic!("a bundle signed by another log key under a pin: {r:?}"),
    }
}

#[test]
fn bp3_a_pin_that_is_not_a_fingerprint_is_refused() {
    let (_, _, _, bundle) = run_mem(41, 4);
    let fp = log_fingerprint_of(&bundle);
    for bad in [
        String::new(),
        fp.to_uppercase(),
        format!("{fp}0"),
        fp[..15].to_string(),
        "zz".repeat(8),
    ] {
        match verify_bundle_pinned(&bundle, &bad) {
            Err(LedgerError::Invalid(_)) => {}
            r => panic!("pin {bad:?}: {r:?}"),
        }
    }
}
