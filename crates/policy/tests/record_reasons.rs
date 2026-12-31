//! Every reason for which the approvals gate stays shut has its own word in the signed decision record, and a record that carries it is read back.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_approvals::{ActionClass, BlockReason};
use entropa_core::Probe;
use entropa_policy::*;
use serde_json::Value;

#[test]
fn rr1_each_reason_of_the_gate_stands_in_the_record_by_its_own_word() {
    let key = Probe::spawn();
    let (e, r) = (
        permissive(),
        req(class(ActionClass::Delete), RoleName::Human),
    );
    let mut words = std::collections::BTreeSet::new();
    for (b, state, reason) in [
        (BlockReason::NoRequest, "none", "gate_no_request"),
        (BlockReason::Pending, "pending", "gate_pending"),
        (BlockReason::Denied, "denied", "gate_denied"),
        (BlockReason::Expired, "expired", "gate_expired"),
        (BlockReason::AlreadyUsed, "used", "gate_already_used"),
        (
            BlockReason::SubjectMismatch,
            "none",
            "gate_subject_mismatch",
        ),
        (
            BlockReason::OlderVersion,
            "older_version",
            "gate_older_version",
        ),
        (BlockReason::Unsettled, "unsettled", "gate_unsettled"),
        (
            BlockReason::ApproverRevoked,
            "approver_revoked",
            "gate_approver_revoked",
        ),
    ] {
        let d = decide(&e, &r, &blocked(b));
        assert_eq!(d.outcome, Outcome::Deny, "{b:?}");
        let rec = sign_record(&key, ACTOR, &r, &d, &e.policy_set_hash(), NOW).unwrap();
        let read = decode_record(&rec.payload).unwrap_or_else(|e| panic!("{b:?}: {e:?}"));
        let v: Value = serde_json::from_str(&read.payload).unwrap();
        assert_eq!(
            (&v["approval_state"], &v["reason"], &v["final"]),
            (&state.into(), &reason.into(), &"deny".into()),
            "{b:?}"
        );
        assert!(words.insert(reason));
        // a reader that does not know the word refuses the record and does not take it for another
        let unknown = rec.payload.replace(reason, &format!("{reason}_x"));
        assert!(decode_record(&unknown).is_err(), "{b:?}");
    }
}
