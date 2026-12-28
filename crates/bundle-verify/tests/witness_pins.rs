//! The browser verifier with pinned witness keys: the verdict says how many statements are from pinned witnesses; without
//! a pin file it says nothing about them.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_bundle_verify::{
    verify_bytes_pinned, verify_bytes_with_witnesses, INVALID, OK, VERIFY,
};
use entropa_witness::log_id_for;
use serde_json::{json, Value};

const GOLDEN: &str = include_str!("../../explorer/tests/golden/bundle_seed1_n5.json");

fn golden() -> Value {
    serde_json::from_str(GOLDEN).unwrap()
}
fn fp() -> String {
    golden()["log"]["fingerprint"].as_str().unwrap().to_string()
}
fn witness_key() -> String {
    let g = golden();
    let a = g["actors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["handle"] == "witness-azure")
        .unwrap();
    a["pubkey_hex"].as_str().unwrap().to_string()
}
fn pin_file(key: &str) -> String {
    json!({"witnesses":[{"key_id": log_id_for(key), "pubkey_hex": key}]}).to_string()
}
fn run(pin: &str, pins: &str) -> (i32, Value) {
    let (code, json) =
        verify_bytes_with_witnesses(GOLDEN.as_bytes(), pin.as_bytes(), pins.as_bytes());
    (code, serde_json::from_str(&json).unwrap())
}
fn listed() -> u64 {
    let n = golden()["witnesses"].as_array().unwrap().len() as u64;
    assert!(n > 0, "the golden bundle is witnessed");
    n
}

#[test]
fn bw1_statements_of_a_pinned_witness_are_counted_in_the_verdict() {
    let (code, v) = run(&fp(), &pin_file(&witness_key()));
    assert_eq!(code, OK, "{v}");
    assert_eq!(v["witnesses_pinned"], listed(), "{v}");
    assert_eq!(v["witnesses_unknown"], 0, "{v}");
}

#[test]
fn bw2_a_witness_that_is_not_pinned_is_not_counted() {
    let (code, v) = run(&fp(), &pin_file(&"ab".repeat(1952)));
    assert_eq!(code, OK, "{v}");
    assert_eq!(v["witnesses_pinned"], 0, "{v}");
    assert_eq!(v["witnesses_unknown"], listed(), "{v}");
}

#[test]
fn bw3_a_bad_pin_file_is_code_1_and_another_log_key_is_code_2() {
    let (code, v) = run(&fp(), "{}");
    assert_eq!(code, INVALID, "{v}");
    let first = if fp().starts_with('0') { '1' } else { '0' };
    let other = format!("{first}{}", &fp()[1..]);
    let (code, v) = run(&other, &pin_file(&witness_key()));
    assert_eq!(code, VERIFY, "{v}");
}

#[test]
fn bw4_without_a_pin_file_the_verdict_says_nothing_about_pinned_witnesses() {
    let (_, json) = verify_bytes_pinned(GOLDEN.as_bytes(), fp().as_bytes());
    assert!(!json.contains("witnesses_pinned"), "{json}");
}
