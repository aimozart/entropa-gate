//! A key given twice must be refused: the reader keeps only the last value, so the first one is carried in the payload past the
//! canary check, the no-free-text rule and the signature. All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;

use common::*;
use entropa_core::Probe;
use serde_json::json;

fn signed(p: &Probe) -> String {
    must(sign_event(
        p,
        &unsigned("session.closed", json!({"alg": "ML-DSA-65"})).to_string(),
    ))
}

/// The signed payload with a second, earlier value for `type` in front.
fn hiding(signed: &str, value: &str) -> String {
    format!("{{\"type\":{},{}", json!(value), &signed[1..])
}

#[test]
fn dk1_a_canary_under_a_repeated_key_is_refused() {
    let p = Probe::spawn();
    let payload = hiding(&signed(&p), concat!("ENTROPA-", "CANARY-hidden"));
    expect_err(decode_event(&payload));
    expect_err(verify_event(&payload, &p.pubkey_hex()));
}

#[test]
fn dk2_free_text_under_a_repeated_key_is_refused() {
    let p = Probe::spawn();
    let payload = hiding(&signed(&p), "synthetic free text that no field allows");
    expect_err(decode_event(&payload));
    expect_err(verify_event(&payload, &p.pubkey_hex()));
}
