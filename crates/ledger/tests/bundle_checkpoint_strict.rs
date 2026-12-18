//! A bundle's checkpoints and head are read as strictly as the raw ledger reader reads checkpoint lines: a closed key
//! set and lower-case hex. A signed checkpoint with an extra key or with upper-case hex is refused as invalid, though
//! its signature (over root, size and time) still holds. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_ledger::*;
use serde_json::{json, Value};

fn bundle() -> String {
    run_mem(31, 4).3
}

/// The bundle with `f` applied to its parsed JSON.
fn changed(f: impl FnOnce(&mut Value)) -> String {
    let mut v: Value = serde_json::from_str(&bundle()).unwrap();
    f(&mut v);
    v.to_string()
}

fn is_invalid(text: &str) -> bool {
    matches!(verify_bundle(text), Err(LedgerError::Invalid(_)))
}

#[test]
fn bc1_the_untouched_bundle_and_its_reserialised_form_verify() {
    assert!(verify_bundle(&bundle()).is_ok());
    assert!(verify_bundle(&changed(|_| {})).is_ok());
}

#[test]
fn bc2_an_extra_key_in_a_checkpoint_is_refused() {
    assert!(is_invalid(&changed(|v| {
        v["checkpoints"][0]["note"] = json!("x");
    })));
}

#[test]
fn bc3_an_extra_key_in_the_head_is_refused() {
    assert!(is_invalid(&changed(|v| {
        v["head"]["note"] = json!("x");
    })));
}

#[test]
fn bc4_upper_case_hex_in_a_checkpoint_or_the_head_is_refused() {
    for key in ["signature", "proposer_pubkey", "root"] {
        let up = |c: &mut Value| {
            let s = c[key].as_str().unwrap().to_uppercase();
            c[key] = json!(s);
        };
        assert!(
            is_invalid(&changed(|v| up(&mut v["checkpoints"][0]))),
            "upper-case {key} in a checkpoint"
        );
        assert!(
            is_invalid(&changed(|v| {
                up(&mut v["head"]);
                let n = v["checkpoints"].as_array().unwrap().len();
                up(&mut v["checkpoints"][n - 1]);
            })),
            "upper-case {key} in the head and the last checkpoint"
        );
    }
}
