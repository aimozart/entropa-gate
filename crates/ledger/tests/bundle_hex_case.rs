//! Every writer of a bundle writes hex in lower case, so the verifier accepts no other spelling: one set of bytes, one text.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_ledger::verify_bundle;
use serde_json::Value;

/// The first hex string at `pointer` (a JSON pointer) has a letter; write it in upper case.
fn upper(bundle: &str, pointer: &str) -> String {
    let mut v: Value = serde_json::from_str(bundle).unwrap();
    let s = v
        .pointer_mut(pointer)
        .unwrap_or_else(|| panic!("{pointer}"));
    let old = s.as_str().unwrap().to_string();
    let new = old.to_ascii_uppercase();
    assert_ne!(old, new, "{pointer} holds no letter");
    *s = Value::String(new);
    v.to_string()
}

#[test]
fn hx1_an_upper_case_hex_field_is_refused() {
    let (_, _, _, bundle) = run_mem(21, 20);
    let v: Value = serde_json::from_str(&bundle).unwrap();
    assert!(verify_bundle(&v.to_string()).is_ok(), "control");
    let actor = v["actors"]
        .as_array()
        .unwrap()
        .iter()
        .position(|a| !a["pubkey_hex"].as_str().unwrap().is_empty())
        .unwrap();
    let receipt = v["receipts"]
        .as_array()
        .unwrap()
        .iter()
        .position(|r| !r["proof"].as_array().unwrap().is_empty())
        .unwrap();
    let consistency = v["consistency"]
        .as_array()
        .unwrap()
        .iter()
        .position(|c| !c["proof"].as_array().unwrap().is_empty())
        .unwrap();
    let accepted: Vec<String> = [
        format!("/actors/{actor}/pubkey_hex"),
        "/records/0/record_hex".to_string(),
        format!("/receipts/{receipt}/proof/0/sibling"),
        format!("/consistency/{consistency}/proof/0"),
        "/log/pubkey_hex".to_string(),
    ]
    .into_iter()
    .filter(|p| verify_bundle(&upper(&bundle, p)).is_ok())
    .collect();
    assert!(accepted.is_empty(), "accepted in upper case: {accepted:?}");
}
