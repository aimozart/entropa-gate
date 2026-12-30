//! S4d: the always-available constructor binds the engine to the directory.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_approvals::{ActionClass, Actor, Directory, Role};
use entropa_policy::*;

fn dir(role: Role) -> Directory {
    let mut d = Directory::default();
    d.actors.insert(
        PRINCIPAL.to_string(),
        Actor {
            pubkey_hex: "ab".into(),
            role,
            may_approve: vec![],
            may_attest_for: vec![],
            revoked_at: None,
        },
    );
    d
}

fn bound(d: Directory) -> Engine {
    Engine::new_bound(SCHEMA, POLICIES, d).unwrap()
}

#[test]
fn n1_new_bound_takes_the_role_from_the_directory_not_the_request() {
    let ai = bound(dir(Role::Ai));
    let r = req(class(ActionClass::Delete), RoleName::Human);
    assert_eq!(
        ai.decide(&r, &allowed(false), Mode::Enforce).outcome,
        Outcome::Deny
    );
    let human = bound(dir(Role::Human));
    let r = req(class(ActionClass::Delete), RoleName::Ai);
    assert_eq!(
        human.decide(&r, &allowed(false), Mode::Enforce).outcome,
        Outcome::Allow
    );
}

#[test]
fn n2_an_unknown_principal_is_denied() {
    let e = bound(Directory::default());
    let d = e.decide(
        &req(Action::ReadLog, RoleName::Human),
        &allowed(false),
        Mode::Enforce,
    );
    assert_eq!(
        (d.outcome, d.reason),
        (Outcome::Deny, Reason::InvalidRequest)
    );
}

#[test]
fn n3_a_principal_with_any_revocation_is_denied_outright() {
    let actions = || {
        let classes = [
            ActionClass::Delete,
            ActionClass::Deploy,
            ActionClass::Merge,
            ActionClass::Direction,
        ];
        [Action::ReadLog, Action::AppendRecord, Action::CallTool]
            .into_iter()
            .chain(classes.map(Action::Class))
    };
    let mut wrong = Vec::new();
    for role in [Role::Human, Role::Ai, Role::Service] {
        // whatever the index: the engine is not told how long the log is
        for at in [0, 1, usize::MAX] {
            let mut d = dir(role);
            d.revoke(PRINCIPAL, at);
            for a in actions() {
                let r = req(a, RoleName::Human);
                let got = bound(d.clone()).decide(&r, &allowed(false), Mode::Enforce);
                if (got.outcome, got.reason) != (Outcome::Deny, Reason::InvalidRequest) {
                    wrong.push(format!("{role:?} {a:?} at {at}: {:?}", got.reason));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} decided: {wrong:#?}", wrong.len());
    // another actor's revocation changes nothing
    let mut d = dir(Role::Ai);
    let mut other = d.actors[PRINCIPAL].clone();
    other.revoked_at = Some(0);
    d.actors.insert(ACTOR.to_string(), other);
    let r = req(Action::ReadLog, RoleName::Ai);
    let got = bound(d).decide(&r, &allowed(false), Mode::Enforce);
    assert_eq!(got.outcome, Outcome::Allow);
}
