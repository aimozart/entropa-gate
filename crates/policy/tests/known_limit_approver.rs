//! A known limit, stated as a test so that it cannot change unnoticed (docs/public/KNOWN-LIMITS.md).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_approvals::{ActionClass, Actor, Directory, Role};
use entropa_policy::*;

fn actor(role: Role) -> Actor {
    Actor {
        pubkey_hex: "ab".into(),
        role,
        may_approve: vec![],
        may_attest_for: vec![],
        revoked_at: None,
    }
}

#[test]
fn known_limit_the_engine_does_not_look_at_the_approver_so_a_revoked_or_missing_one_still_counts() {
    let mut d = Directory::default();
    d.actors.insert(PRINCIPAL.to_string(), actor(Role::Human));
    let r = req(class(ActionClass::Delete), RoleName::Human);
    // the approver has no entry at all
    let e = Engine::new_bound(SCHEMA, POLICIES, d.clone()).unwrap();
    let got = e.decide(&r, &allowed(false), Mode::Enforce);
    assert_eq!(got.outcome, Outcome::Allow);
    // the approver's key is revoked
    d.actors.insert(ACTOR.to_string(), actor(Role::Human));
    d.revoke(ACTOR, 0);
    let e = Engine::new_bound(SCHEMA, POLICIES, d).unwrap();
    let got = e.decide(&r, &allowed(false), Mode::Enforce);
    assert_eq!(got.outcome, Outcome::Allow);
}
