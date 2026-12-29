//! A witness statement changed anywhere no longer verifies: every byte outside the key and the signature, a sample of those two,
//! every cut, and every field taken from another statement of the same witness. All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_core::anchor::sign_v3;
use entropa_witness::verify_statement;
use serde_json::{json, Value};

const LEDGER: [u8; 32] = [7; 32];

/// Two statements of one witness about one log (they differ in size, root, times and what came before), and its key.
fn version_1() -> (String, String, String) {
    let log = log_with(6);
    let (w, _) = witness(&log, true);
    let first = w
        .cosign(&body(&log.log_id(), &log.checkpoint(4, TS), &[]), NOW)
        .unwrap();
    let second = body(&log.log_id(), &log.checkpoint(6, TS + 5), &log.proof(4, 6));
    (first, w.cosign(&second, NOW + 9).unwrap(), w.pubkey_hex())
}

fn version_2() -> (String, String) {
    let log = log_with(5);
    let (w, _) = witness(&log, true);
    let w = w
        .with_v3_ledgers(&log.log_id(), &[hex::encode(LEDGER)])
        .unwrap();
    let cp = sign_v3(
        &log.probe,
        &LEDGER,
        "decisions",
        1,
        &[0; 32],
        &[9; 32],
        5,
        TS,
    )
    .unwrap();
    let b = json!({"v": 2, "log_id": log.log_id(), "checkpoint": cp, "consistency": []});
    (w.cosign(&b.to_string(), NOW).unwrap(), w.pubkey_hex())
}

/// The places to change: all of them, but one in 101 inside the two long hex values.
fn places(json: &str) -> Vec<usize> {
    let v: Value = serde_json::from_str(json).unwrap();
    let long: Vec<std::ops::Range<usize>> = ["witness_pubkey", "sig"]
        .iter()
        .map(|k| {
            let text = v[*k].as_str().unwrap();
            let at = json.find(text).unwrap();
            at..at + text.len()
        })
        .collect();
    (0..json.len())
        .filter(|i| {
            long.iter()
                .find(|r| r.contains(i))
                .is_none_or(|r| (i - r.start) % 101 == 0 || i + 1 == r.end)
        })
        .collect()
}

fn accepted_changes(json: &str, key: &str) -> Vec<String> {
    verify_statement(json, key).expect("the unchanged statement verifies");
    let mut wrong = Vec::new();
    let mut tried = 0;
    let mut check = |name: String, changed: Vec<u8>| {
        tried += 1;
        // not UTF-8 text: it cannot even be handed over
        if String::from_utf8(changed).is_ok_and(|s| verify_statement(&s, key).is_ok()) {
            wrong.push(name);
        }
    };
    for i in places(json) {
        let bytes = json.as_bytes();
        let mut flipped = bytes.to_vec();
        flipped[i] ^= 1;
        check(format!("flip {i}"), flipped);
        let mut removed = bytes.to_vec();
        removed.remove(i);
        check(format!("remove {i}"), removed);
        check(format!("cut {i}"), bytes[..i].to_vec());
    }
    assert!(tried > 1000, "only {tried} changes were tried");
    wrong
}

#[test]
fn st1_a_version_1_statement_changed_anywhere_is_refused() {
    let (json, _, key) = version_1();
    assert_eq!(accepted_changes(&json, &key), Vec::<String>::new());
}

#[test]
fn st2_a_version_2_statement_changed_anywhere_is_refused() {
    let (json, key) = version_2();
    assert!(
        json.contains("ledger_id"),
        "setup: not a version 2 statement"
    );
    assert_eq!(accepted_changes(&json, &key), Vec::<String>::new());
}

#[test]
fn st3_a_field_taken_from_another_statement_of_the_same_witness_is_refused() {
    let (a, b, key) = version_1();
    verify_statement(&a, &key).unwrap();
    verify_statement(&b, &key).unwrap();
    let (a, b): (Value, Value) = (
        serde_json::from_str(&a).unwrap(),
        serde_json::from_str(&b).unwrap(),
    );
    let mut moved = Vec::new();
    for (name, value) in b.as_object().unwrap() {
        if a[name] == *value {
            continue;
        }
        let mut mixed = a.clone();
        mixed[name] = value.clone();
        assert!(
            verify_statement(&mixed.to_string(), &key).is_err(),
            "{name} was taken over"
        );
        moved.push(name.as_str());
    }
    moved.sort_unstable();
    assert_eq!(
        moved,
        [
            "log_timestamp",
            "previous_root",
            "previous_size",
            "root",
            "sig",
            "size",
            "witness_time"
        ]
    );
}
