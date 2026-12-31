//! The state names the first event that is dated further ahead than the clock given allows. In the library that shuts nobody else's request.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;

use common::*;
use entropa_approvals::*;

#[test]
fn da1_the_first_event_dated_ahead_is_named_and_shuts_no_other_request() {
    let f = fx();
    let class = ActionClass::Merge;
    let ask = f.request(class, "s", NOW - 100, 3_600);
    let yes = f.approve_by(&f.owner, &f.owner_id, &ask.event.request_id, NOW - 90);
    let edge = f.request(class, "edge", NOW + MAX_SKEW_SECS, 3_600);
    let first = f.request(class, "first", NOW + MAX_SKEW_SECS + 7, 3_600);
    let second = f.request(class, "second", NOW + 99_999, 3_600);
    let whole = [ask, yes, edge, first, second];
    let state = |n: usize, d: &Directory| replay(&log_with(&whole[..n]), d, NOW);
    assert_eq!(state(3, &f.dir).dated_ahead(), None);
    let s = state(5, &f.dir);
    assert_eq!(s.dated_ahead(), Some((3, NOW + MAX_SKEW_SECS + 7)));
    let got = check(&s, class, &subject("s"), NOW, &policy_all());
    assert!(matches!(got, GateDecision::Allowed { .. }), "{got:?}");
    // also when its signer does not count any more
    let mut d = f.dir.clone();
    d.revoke(&f.requester_id, 3);
    let s = state(5, &d);
    assert_eq!(s.rejected[0].reason, RejectReason::RevokedKey);
    assert_eq!(s.dated_ahead(), Some((3, NOW + MAX_SKEW_SECS + 7)));
}

/// Nothing of the directory changes: whoever asks with a clock that stands between the approval and its use never gets it allowed.
#[test]
fn da2_a_used_approval_is_shut_for_a_clock_behind_its_use() {
    let f = fx();
    let class = ActionClass::Merge;
    let asked = NOW - 2_000;
    let ask = f.request(class, "s", asked, 3_600);
    let id = ask.event.request_id.clone();
    let yes = f.approve_by(&f.owner, &f.owner_id, &id, asked + 1);
    let used = f.consume_by_requester(&id, asked + 1_000);
    let log = log_with(&[ask, yes, used]);
    let at = |after: u64| {
        let now = asked + after;
        check(
            &replay(&log, &f.dir, now),
            class,
            &subject("s"),
            now,
            &policy_all(),
        )
    };
    for after in [900, 700] {
        assert_eq!(at(after), GateDecision::Blocked(BlockReason::AlreadyUsed));
    }
    for after in [699, 500, 2] {
        let got = at(after);
        assert_eq!(
            got,
            GateDecision::Blocked(BlockReason::Unsettled),
            "{after}"
        );
    }
}
