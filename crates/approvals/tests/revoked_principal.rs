//! An attestation speaks in the principal's name, so revoking the principal must stop it, as revoking the signer does.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;

use common::*;
use entropa_approvals::*;

#[test]
fn rp1_an_attestation_for_a_revoked_principal_is_rejected() {
    let f = fx();
    let class = ActionClass::Direction;
    let req = f.request(class, "s1", NOW - 100, 86_400);
    let att = f.attest_approve(&req.event.request_id, NOW - 50);
    let log = log_with(&[req, att]);

    let mut dir = f.dir.clone();
    dir.revoke(&f.principal_id, 0);
    let state = replay(&log, &dir, NOW);
    let rejected: Vec<_> = state.rejected.iter().map(|r| (r.index, r.reason)).collect();
    assert_eq!(rejected, vec![(1, RejectReason::RevokedKey)]);
    let got = check(&state, class, &subject("s1"), NOW, &policy_default());
    assert!(!matches!(got, GateDecision::Allowed { .. }), "{got:?}");

    // revoked only after the attestation was recorded: the event counts, as a signer's own earlier decision does, and opens nothing any more
    let mut later = f.dir.clone();
    later.revoke(&f.principal_id, 2);
    let state = replay(&log, &later, NOW);
    assert!(state.rejected.is_empty(), "{:?}", state.rejected);
    let got = check(&state, class, &subject("s1"), NOW, &policy_default());
    assert_eq!(got, GateDecision::Blocked(BlockReason::ApproverRevoked));
}
