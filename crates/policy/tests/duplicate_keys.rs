//! A decision record with a repeated key must be refused: the reader keeps only the last value, so the first is carried along
//! unread. All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_approvals::ActionClass;
use entropa_core::Probe;
use entropa_policy::*;

#[test]
fn dk3_a_decision_record_with_a_repeated_key_is_refused() {
    let e = reference();
    let r = req(class(ActionClass::Deploy), RoleName::Ai);
    let d = decide(&e, &r, &allowed(false));
    let rec = sign_record(&Probe::spawn(), ACTOR, &r, &d, &e.policy_set_hash(), NOW).unwrap();
    assert!(decode_record(&rec.payload).is_ok());
    let hidden = format!(
        "{{\"reason\":\"synthetic free text that no field allows\",{}",
        &rec.payload[1..]
    );
    assert!(decode_record(&hidden).is_err());
}
