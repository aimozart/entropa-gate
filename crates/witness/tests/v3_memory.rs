//! The witness's store remembers that a key has had a v3 checkpoint cosigned: removing the ledger list from the
//! configuration does not open the key to a v1 or v2 history again. All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_core::anchor::{sign_v2, sign_v3};
use entropa_witness::WitnessError;
use serde_json::json;

const LEDGER: [u8; 32] = [7; 32];

fn v3_body(log: &SynthLog) -> String {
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
    json!({"v": 2, "log_id": log.log_id(), "checkpoint": cp, "consistency": []}).to_string()
}

#[test]
fn vm1_without_its_list_a_key_with_v3_state_takes_no_v1_and_no_v2() {
    let log = log_with(5);
    let store = TestStore::new();
    let w = witness_with(&log, true, store.clone())
        .with_v3_ledgers(&log.log_id(), &[hex::encode(LEDGER)])
        .unwrap();
    w.cosign(&v3_body(&log), TS).unwrap();
    // restarted with the list removed
    let w = witness_with(&log, true, store.clone());
    let v1 = request_value(&log.log_id(), &log.checkpoint(3, TS), &[]).to_string();
    let e = cosign_err(&w, &v1, TS);
    assert!(matches!(e, WitnessError::LedgerNotAccepted), "{e:?}");
    let cp = sign_v2(&log.probe, 1, &[0; 32], &[9; 32], 5, TS).unwrap();
    let v2 = json!({"v": 2, "log_id": log.log_id(), "checkpoint": cp, "consistency": []});
    let e = cosign_err(&w, &v2.to_string(), TS);
    assert!(matches!(e, WitnessError::LedgerNotAccepted), "{e:?}");
    assert!(store.state(&log.log_id()).is_none());
}

#[test]
fn vm2_a_key_that_never_had_v3_state_is_as_before() {
    let log = log_with(5);
    let store = TestStore::new();
    let w = witness_with(&log, true, store.clone());
    let v1 = request_value(&log.log_id(), &log.checkpoint(3, TS), &[]).to_string();
    w.cosign(&v1, TS).unwrap();
    assert!(store.state(&log.log_id()).is_some());
}
