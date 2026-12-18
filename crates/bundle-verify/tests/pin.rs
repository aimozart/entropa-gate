//! The browser verifier's verdict names the log key that signed the bundle and says whether it was checked against a
//! pinned key; under a pin, a bundle signed by any other key is code 2.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_bundle_verify::{verify_bytes, verify_bytes_pinned, INVALID, OK, VERIFY};
use serde_json::Value;

const GOLDEN: &str = include_str!("../../explorer/tests/golden/bundle_seed1_n5.json");

fn fp() -> String {
    serde_json::from_str::<Value>(GOLDEN).unwrap()["log"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string()
}

fn verdict(json: &str) -> Value {
    serde_json::from_str(json).unwrap()
}

#[test]
fn pv1_an_unpinned_verdict_names_the_key_and_says_it_was_not_pinned() {
    let (code, json) = verify_bytes(GOLDEN.as_bytes());
    assert_eq!(code, OK);
    let v = verdict(&json);
    assert_eq!(v["log_fingerprint"], fp());
    assert_eq!(v["pinned"], false);
}

#[test]
fn pv2_a_pinned_verdict_accepts_its_key_and_refuses_another() {
    let (code, json) = verify_bytes_pinned(GOLDEN.as_bytes(), fp().as_bytes());
    assert_eq!(code, OK, "{json}");
    let v = verdict(&json);
    assert_eq!(v["log_fingerprint"], fp());
    assert_eq!(v["pinned"], true);
    let first = if fp().starts_with('0') { '1' } else { '0' };
    let other = format!("{first}{}", &fp()[1..]);
    let (code, json) = verify_bytes_pinned(GOLDEN.as_bytes(), other.as_bytes());
    assert_eq!(code, VERIFY, "{json}");
    assert!(
        !json.contains(&fp()),
        "a refused verdict names no key: {json}"
    );
}

#[test]
fn pv3_a_pin_that_is_not_a_fingerprint_is_code_1() {
    for bad in ["", "ABCDEF0123456789", "0123", "zzzzzzzzzzzzzzzz"] {
        let (code, _) = verify_bytes_pinned(GOLDEN.as_bytes(), bad.as_bytes());
        assert_eq!(code, INVALID, "pin {bad:?}");
    }
}
