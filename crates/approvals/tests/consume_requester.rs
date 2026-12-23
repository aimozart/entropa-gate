//! Only the requester may consume its approved request: a consume signed by another actor of the directory (an approver,
//! a service) is rejected and the approval stays usable; a consume after the request's expiry is rejected. All data synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_approvals::BlockReason::*;
use entropa_approvals::*;
use entropa_core::Probe;

const REQ_TS: u64 = NOW - 1000;
const DEC_TS: u64 = NOW - 500;

fn reasons(s: &State) -> Vec<(usize, RejectReason)> {
    s.rejected.iter().map(|r| (r.index, r.reason)).collect()
}
fn gate(state: &State) -> GateDecision {
    check(
        state,
        ActionClass::Delete,
        &subject("s1"),
        NOW,
        &policy_default(),
    )
}
fn consume_by(who: &Probe, who_id: &str, rid: &str, ts: u64) -> SignedEvent {
    must(sign(who, &Event::consume(who_id, ts, rid)))
}

#[test]
fn cr1_another_actor_cannot_consume_someone_elses_approval() {
    let f = fx();
    let req = f.request(ActionClass::Delete, "s1", REQ_TS, 86_400);
    let rid = req.event.request_id.clone();
    let a = f.approve_by(&f.owner, &f.owner_id, &rid, DEC_TS);
    let other = consume_by(&f.svc, &f.svc_id, &rid, DEC_TS + 10);
    let state = replay(&log_with(&[req, a, other]), &f.dir, NOW);
    assert_eq!(reasons(&state), vec![(2, RejectReason::BadConsume)]);
    assert!(
        matches!(gate(&state), GateDecision::Allowed { .. }),
        "the approval must stay usable"
    );
}

#[test]
fn cr2_the_approver_cannot_consume_the_approval_it_gave() {
    let f = fx();
    let req = f.request(ActionClass::Delete, "s1", REQ_TS, 86_400);
    let rid = req.event.request_id.clone();
    let a = f.approve_by(&f.owner, &f.owner_id, &rid, DEC_TS);
    let by_approver = consume_by(&f.owner, &f.owner_id, &rid, DEC_TS + 10);
    let state = replay(&log_with(&[req, a, by_approver]), &f.dir, NOW);
    assert_eq!(reasons(&state), vec![(2, RejectReason::BadConsume)]);
    assert!(matches!(gate(&state), GateDecision::Allowed { .. }));
}

#[test]
fn cr3_the_requester_consumes_once_and_not_twice() {
    let f = fx();
    let req = f.request(ActionClass::Delete, "s1", REQ_TS, 86_400);
    let rid = req.event.request_id.clone();
    let a = f.approve_by(&f.owner, &f.owner_id, &rid, DEC_TS);
    let once = f.consume_by_requester(&rid, DEC_TS + 10);
    let twice = f.consume_by_requester(&rid, DEC_TS + 20);
    let state = replay(
        &log_with(&[req.clone(), a.clone(), once.clone()]),
        &f.dir,
        NOW,
    );
    assert!(reasons(&state).is_empty());
    assert_eq!(gate(&state), GateDecision::Blocked(AlreadyUsed));
    let state = replay(&log_with(&[req, a, once, twice]), &f.dir, NOW);
    assert_eq!(reasons(&state), vec![(3, RejectReason::BadConsume)]);
}

#[test]
fn cr4_a_consume_after_the_request_expired_is_rejected() {
    let f = fx();
    let req = f.request(ActionClass::Delete, "s1", REQ_TS, 600);
    let rid = req.event.request_id.clone();
    let a = f.approve_by(&f.owner, &f.owner_id, &rid, REQ_TS + 100);
    let late = f.consume_by_requester(&rid, REQ_TS + 601);
    let state = replay(&log_with(&[req, a, late]), &f.dir, NOW);
    assert_eq!(reasons(&state), vec![(2, RejectReason::Expired)]);
}

#[test]
fn cr5_a_revoked_requester_key_or_a_key_outside_the_directory_cannot_consume() {
    let f = fx();
    let req = f.request(ActionClass::Delete, "s1", REQ_TS, 86_400);
    let rid = req.event.request_id.clone();
    let a = f.approve_by(&f.owner, &f.owner_id, &rid, DEC_TS);
    let used = f.consume_by_requester(&rid, DEC_TS + 10);
    let mut dir = f.dir.clone();
    dir.actors.get_mut(&f.requester_id).unwrap().revoked_at = Some(2);
    let state = replay(&log_with(&[req.clone(), a.clone(), used]), &dir, NOW);
    assert_eq!(reasons(&state), vec![(2, RejectReason::RevokedKey)]);
    let stranger = Probe::spawn();
    let outside = consume_by(&stranger, "ffffffffffffffff", &rid, DEC_TS + 10);
    let state = replay(&log_with(&[req, a, outside]), &f.dir, NOW);
    assert_eq!(reasons(&state), vec![(2, RejectReason::UnknownActor)]);
    assert!(matches!(gate(&state), GateDecision::Allowed { .. }));
}
