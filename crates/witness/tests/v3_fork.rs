//! A history the witness has signed cannot be forked by sending the other branch as a v3 checkpoint. All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_core::anchor::sign_v3;
use entropa_core::transparency_log::TransparencyLog;
use entropa_witness::WitnessError;
use serde_json::json;

#[test]
fn vf1_a_fork_sent_as_v3_is_not_signed() {
    let log = log_with(5);
    let (w, _store) = witness(&log, true);
    let seen = request_value(&log.log_id(), &log.checkpoint(5, TS), &[]);
    cosign_ok(&w, &seen.to_string(), TS);

    // another history of the same size, signed by the same log key
    let mut fork = TransparencyLog::new();
    for i in 0..5 {
        fork.append(format!("fork-{i}").as_bytes());
    }
    let cp = fork.checkpoint(&log.probe, TS);
    let control = request_value(&log.log_id(), &cp, &[]).to_string();
    assert!(
        matches!(w.cosign(&control, TS), Err(WitnessError::Equivocation)),
        "control: the fork sent as v1 is equivocation"
    );

    let v3 = sign_v3(
        &log.probe,
        &[7; 32],
        "decisions",
        1,
        &[0; 32],
        &cp.root,
        cp.size,
        TS,
    )
    .unwrap();
    let body =
        json!({"v": 2, "log_id": log.log_id(), "checkpoint": v3, "consistency": []}).to_string();
    let answer = w.cosign(&body, TS);
    assert!(
        answer.is_err(),
        "the witness signed the other branch: {answer:?}"
    );
}

#[test]
fn vf2_a_fork_of_a_v3_history_sent_as_v1_is_not_signed() {
    let log = log_with(5);
    let (w, _store) = witness(&log, true);
    let w = w
        .with_v3_ledgers(&log.log_id(), &[hex::encode([7u8; 32])])
        .unwrap();
    let seen = log.checkpoint(5, TS);
    let v3 = sign_v3(
        &log.probe,
        &[7; 32],
        "decisions",
        1,
        &[0; 32],
        &seen.root,
        5,
        TS,
    )
    .unwrap();
    let body = json!({"v": 2, "log_id": log.log_id(), "checkpoint": v3, "consistency": []});
    cosign_ok(&w, &body.to_string(), TS);

    let mut fork = TransparencyLog::new();
    for i in 0..5 {
        fork.append(format!("fork-{i}").as_bytes());
    }
    let cp = fork.checkpoint(&log.probe, TS);
    let answer = w.cosign(&request_value(&log.log_id(), &cp, &[]).to_string(), TS);
    assert!(
        answer.is_err(),
        "the witness signed the other branch: {answer:?}"
    );
}
