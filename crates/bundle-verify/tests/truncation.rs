//! The browser verifier's verdict on a bundle with records taken off the end: code 2 (does not verify), never 0.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_bundle_verify::{verify_bytes, OK, VERIFY};

const GOLDEN: &str = include_str!("../../explorer/tests/golden/bundle_seed1_n5.json");

fn without_last(k: usize) -> Vec<u8> {
    let mut v: serde_json::Value = serde_json::from_str(GOLDEN).unwrap();
    for key in ["records", "receipts"] {
        let a = v[key].as_array_mut().unwrap();
        let n = a.len();
        a.truncate(n - k);
    }
    v.to_string().into_bytes()
}

#[test]
fn tv1_the_golden_bundle_verifies() {
    assert_eq!(verify_bytes(GOLDEN.as_bytes()).0, OK);
}

#[test]
fn tv2_records_taken_off_the_end_are_code_2() {
    let n = serde_json::from_str::<serde_json::Value>(GOLDEN).unwrap()["records"]
        .as_array()
        .unwrap()
        .len();
    for k in [1, 5, n] {
        let (code, json) = verify_bytes(&without_last(k));
        assert_eq!(code, VERIFY, "{k} of {n} records removed: {json}");
    }
}
