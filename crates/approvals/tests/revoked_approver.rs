//! An approval that is not used yet rests on the keys behind it: when one of them is revoked in the directory held, from whatever record number
//! on, the approval opens nothing any more, for every class and every version of the event. What was used before stays used.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;

use common::*;
use entropa_approvals::*;

const REVOKED: GateDecision = GateDecision::Blocked(BlockReason::ApproverRevoked);

struct Asked {
    f: Fx,
    ask: Event,
    log: Vec<SignedEvent>,
}
/// A request of version 3 and its approval by the owner's own key, or by the reviewer for the person without one.
fn asked(class: ActionClass, attested: bool) -> Asked {
    let f = fx();
    let node = "ab".repeat(32);
    let ask = Event::request_v3(
        &node,
        &f.requester_id,
        NOW - 100,
        class,
        &subject("s"),
        "a",
        3_600,
    );
    let basis = subject("chat");
    let yes = if attested {
        let (of, basis) = (Some(f.principal_id.as_str()), Some(basis.as_str()));
        let e = Event::approve_request(&ask, &f.reviewer_id, NOW - 90, of, basis);
        must(sign(&f.reviewer, &must(e)))
    } else {
        let e = Event::approve_request(&ask, &f.owner_id, NOW - 90, None, None);
        must(sign(&f.owner, &must(e)))
    };
    let log = vec![must(sign(&f.requester, &ask)), yes];
    Asked { f, ask, log }
}
impl Asked {
    fn gate(&self, d: &Directory, class: ActionClass) -> GateDecision {
        let state = replay(&log_with(&self.log), d, NOW);
        assert_eq!(state.rejected, []);
        check(&state, class, &subject("s"), NOW, &policy_all())
    }
}
fn revoked(d: &Directory, id: &str, at: usize) -> Directory {
    let mut d = d.clone();
    d.actors.get_mut(id).unwrap().revoked_at = Some(at);
    d
}
fn open(g: &GateDecision) -> bool {
    matches!(g, GateDecision::Allowed { .. })
}

#[test]
fn ra1_an_unused_approval_is_shut_for_every_class_when_its_approver_is_revoked() {
    for class in ActionClass::ALL {
        let x = asked(class, false);
        assert!(open(&x.gate(&x.f.dir, class)), "{class:?}");
        // from the next record on, or from one far ahead
        for at in [2, 1_000_000] {
            let d = revoked(&x.f.dir, &x.f.owner_id, at);
            assert_eq!(x.gate(&d, class), REVOKED, "{class:?} from {at}");
        }
        // the one who asked, or somebody who has no part in it
        for id in [&x.f.requester_id, &x.f.svc_id, &x.f.reviewer_id] {
            assert!(open(&x.gate(&revoked(&x.f.dir, id, 2), class)), "{class:?}");
        }
    }
}

#[test]
fn ra2_an_approval_on_somebodys_word_rests_on_both_of_them() {
    let class = ActionClass::Direction;
    let x = asked(class, true);
    assert!(open(&x.gate(&x.f.dir, class)));
    for id in [&x.f.reviewer_id, &x.f.principal_id] {
        assert_eq!(x.gate(&revoked(&x.f.dir, id, 2), class), REVOKED);
    }
    assert!(open(&x.gate(&revoked(&x.f.dir, &x.f.owner_id, 2), class)));
}

#[test]
fn ra3_what_was_used_or_denied_before_stays_so_and_a_new_question_is_open() {
    let class = ActionClass::Merge;
    let mut x = asked(class, false);
    let used = must(Event::consume_request(&x.ask, &x.f.requester_id, NOW - 80));
    x.log.push(must(sign(&x.f.requester, &used)));
    let d = revoked(&x.f.dir, &x.f.owner_id, 3);
    assert_eq!(
        x.gate(&d, class),
        GateDecision::Blocked(BlockReason::AlreadyUsed)
    );
    let mut x = asked(class, false);
    x.log.truncate(1);
    let no = Event::deny_request(
        &x.ask,
        &x.f.owner_id,
        NOW - 90,
        ReasonCode::Other,
        None,
        None,
    );
    x.log.push(must(sign(&x.f.owner, &must(no))));
    let d = revoked(&x.f.dir, &x.f.owner_id, 2);
    assert_eq!(
        x.gate(&d, class),
        GateDecision::Blocked(BlockReason::Denied)
    );
}

/// "Now" is the directory the reader holds: with an older one, or the revocation taken out again, the approval is open.
#[test]
fn ra4_the_directory_held_decides_and_versions_1_and_2_are_judged_alike() {
    let class = ActionClass::Merge;
    let x = asked(class, false);
    let d = revoked(&x.f.dir, &x.f.owner_id, 2);
    assert_eq!(x.gate(&d, class), REVOKED);
    assert!(open(&x.gate(&x.f.dir, class)));
    let f = &x.f;
    for version in [1, 2] {
        let s = subject("s");
        let (ask, v2) = if version == 1 {
            (
                Event::request(&f.requester_id, NOW - 100, class, &s, "a", 3_600),
                false,
            )
        } else {
            let node = "ab".repeat(32);
            let e =
                Event::request_for_node(&node, &f.requester_id, NOW - 100, class, &s, "a", 3_600);
            (e, true)
        };
        let yes = Event::approve(&f.owner_id, NOW - 90, &ask.request_id, None, None);
        let yes = if v2 { yes.v2() } else { yes };
        let log = [must(sign(&f.requester, &ask)), must(sign(&f.owner, &yes))];
        let state = replay(&log_with(&log), &d, NOW);
        let got = check(&state, class, &s, NOW, &policy_all());
        assert_eq!(got, REVOKED, "version {version}");
    }
}

/// Both an event that stopped counting and a revoked approver: the approver is named. Nothing hangs on the order, but it does not change by itself.
#[test]
fn ra5_a_request_that_is_unsettled_too_names_the_revoked_approver() {
    let class = ActionClass::Merge;
    let mut x = asked(class, false);
    let used = must(Event::consume_request(&x.ask, &x.f.requester_id, NOW - 80));
    x.log.push(must(sign(&x.f.requester, &used)));
    let only_use = revoked(&x.f.dir, &x.f.requester_id, 2);
    let both = revoked(&only_use, &x.f.owner_id, 2);
    for (d, why) in [
        (&only_use, BlockReason::Unsettled),
        (&both, BlockReason::ApproverRevoked),
    ] {
        let state = replay(&log_with(&x.log), d, NOW);
        assert_eq!(state.rejected.len(), 1);
        let got = check(&state, class, &subject("s"), NOW, &policy_all());
        assert_eq!(got, GateDecision::Blocked(why));
    }
}
