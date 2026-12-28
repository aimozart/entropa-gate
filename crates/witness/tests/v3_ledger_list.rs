//! The list of v3 ledgers a witness accepts for a log key. All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_core::anchor::{sign_v2, sign_v3};
use entropa_witness::WitnessError;
use serde_json::json;

const LISTED: [u8; 32] = [7; 32];
const UNLISTED: [u8; 32] = [8; 32];

fn v3_body(log: &SynthLog, ledger: &[u8; 32]) -> String {
    let cp = sign_v3(
        &log.probe,
        ledger,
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
fn vl1_a_ledger_that_is_not_listed_is_refused_and_nothing_is_stored() {
    let log = log_with(5);
    let (w, store) = witness(&log, true);
    let w = w
        .with_v3_ledgers(&log.log_id(), &[hex::encode(LISTED)])
        .unwrap();
    let e = cosign_err(&w, &v3_body(&log, &UNLISTED), TS);
    assert!(matches!(e, WitnessError::LedgerNotAccepted), "{e:?}");
    assert!(store.inner.lock().unwrap().states.is_empty());
}

#[test]
fn vl2_a_listed_log_takes_no_v1_and_no_v2_checkpoint() {
    let log = log_with(5);
    let (w, store) = witness(&log, true);
    let w = w
        .with_v3_ledgers(&log.log_id(), &[hex::encode(LISTED)])
        .unwrap();
    let v1 = request_value(&log.log_id(), &log.checkpoint(5, TS), &[]).to_string();
    let e = cosign_err(&w, &v1, TS);
    assert!(matches!(e, WitnessError::LedgerNotAccepted), "{e:?}");
    let cp = sign_v2(&log.probe, 1, &[0; 32], &[9; 32], 5, TS).unwrap();
    let v2 = json!({"v": 2, "log_id": log.log_id(), "checkpoint": cp, "consistency": []});
    let e = cosign_err(&w, &v2.to_string(), TS);
    assert!(matches!(e, WitnessError::LedgerNotAccepted), "{e:?}");
    assert!(store.inner.lock().unwrap().states.is_empty());
}

#[test]
fn vl3_a_log_without_a_list_takes_no_v3_checkpoint() {
    let log = log_with(5);
    let (w, store) = witness(&log, true);
    let e = cosign_err(&w, &v3_body(&log, &LISTED), TS);
    assert!(matches!(e, WitnessError::LedgerNotAccepted), "{e:?}");
    assert!(store.inner.lock().unwrap().states.is_empty());
}

#[test]
fn vl4_a_bad_list_is_refused() {
    let id = hex::encode(LISTED);
    let lists: [Vec<String>; 6] = [
        vec![],
        vec![id.clone(), id.clone()],
        vec!["07".into()],
        vec![id.replace('0', "g")],
        vec![hex::encode([0xAB; 32]).to_uppercase()],
        vec![id.clone(), String::new()],
    ];
    for list in lists {
        let log = log_with(1);
        let (w, _) = witness(&log, true);
        assert!(w.with_v3_ledgers(&log.log_id(), &list).is_err(), "{list:?}");
    }
    let log = log_with(1);
    let (w, _) = witness(&log, true);
    assert!(
        w.with_v3_ledgers(&"0".repeat(64), std::slice::from_ref(&id))
            .is_err(),
        "unknown log"
    );
    let (w, _) = witness(&log, true);
    let once = w
        .with_v3_ledgers(&log.log_id(), std::slice::from_ref(&id))
        .unwrap();
    assert!(once.with_v3_ledgers(&log.log_id(), &[id]).is_err(), "twice");
}
