//! What version 3 changes in the replay: it ends the questions of the older versions, and a question with an event that does not count any
//! more, because the directory was changed after it was recorded, stays shut: a change that only takes something away opens nothing.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;

use common::*;
use entropa_approvals::*;
use entropa_core::Probe;

const CLASS: ActionClass = ActionClass::Direction;

/// The usual people and a second approver, on one node.
struct World {
    f: Fx,
    second: Probe,
    second_id: String,
    node: String,
}

fn world() -> World {
    let mut f = fx();
    let second = Probe::spawn();
    let entry = Actor {
        pubkey_hex: second.pubkey_hex(),
        ..f.dir.actors[&f.owner_id].clone()
    };
    let second_id = f.dir.add(entry);
    let node = node_id(&Probe::spawn().pubkey_hex());
    World {
        f,
        second,
        second_id,
        node,
    }
}

impl World {
    /// A request of version 1, 2 or 3.
    fn ask(&self, version: u8, word: &str, ts: u64) -> SignedEvent {
        let (id, s) = (&self.f.requester_id, subject(word));
        let e = match version {
            1 => Event::request(id, ts, CLASS, &s, "a", 86_400),
            2 => Event::request_for_node(&self.node, id, ts, CLASS, &s, "a", 86_400),
            _ => Event::request_v3(&self.node, id, ts, CLASS, &s, "a", 86_400),
        };
        must(sign(&self.f.requester, &e))
    }
    fn yes(&self, second: bool, to: &SignedEvent, ts: u64) -> SignedEvent {
        let (k, id) = self.approver(second);
        must(sign(
            k,
            &must(Event::approve_request(&to.event, id, ts, None, None)),
        ))
    }
    fn no(&self, second: bool, to: &SignedEvent, ts: u64) -> SignedEvent {
        let (k, id) = self.approver(second);
        must(sign(
            k,
            &must(Event::deny_request(
                &to.event,
                id,
                ts,
                ReasonCode::Other,
                None,
                None,
            )),
        ))
    }
    fn attested(&self, to: &SignedEvent, ts: u64) -> SignedEvent {
        let (f, basis) = (&self.f, subject("chat"));
        let e = Event::approve_request(
            &to.event,
            &f.reviewer_id,
            ts,
            Some(&f.principal_id),
            Some(&basis),
        );
        must(sign(&f.reviewer, &must(e)))
    }
    fn used(&self, of: &SignedEvent, ts: u64) -> SignedEvent {
        must(sign(
            &self.f.requester,
            &must(Event::consume_request(&of.event, &self.f.requester_id, ts)),
        ))
    }
    fn approver(&self, second: bool) -> (&Probe, &str) {
        if second {
            (&self.second, &self.second_id)
        } else {
            (&self.f.owner, &self.f.owner_id)
        }
    }
    fn without(&self, ids: &[&str]) -> Directory {
        let mut d = self.f.dir.clone();
        for id in ids {
            assert!(d.actors.remove(*id).is_some());
        }
        d
    }
}

fn answer(events: &[SignedEvent], d: &Directory, word: &str) -> GateDecision {
    check(
        &replay(&log_with(events), d, NOW),
        CLASS,
        &subject(word),
        NOW,
        &policy_all(),
    )
}
fn refused(events: &[SignedEvent], d: &Directory) -> Vec<(usize, RejectReason)> {
    let s = replay(&log_with(events), d, NOW);
    s.rejected.iter().map(|r| (r.index, r.reason)).collect()
}
fn open(g: &GateDecision) -> bool {
    matches!(g, GateDecision::Allowed { .. })
}

#[test]
fn r1_an_event_of_version_3_ends_every_open_question_of_an_older_version() {
    let w = world();
    let d = &w.f.dir;
    for older in [1, 2] {
        let q = w.ask(older, "old", NOW - 100);
        let mut log = vec![q.clone(), w.yes(false, &q, NOW - 90)];
        assert!(open(&answer(&log, d, "old")), "version {older}");
        log.push(w.ask(3, "new", NOW - 80));
        assert_eq!(
            answer(&log, d, "old"),
            GateDecision::Blocked(BlockReason::OlderVersion)
        );
        // what was used or denied before stays what it was, and one still open says why it cannot be answered
        let used = [
            log[0].clone(),
            log[1].clone(),
            w.used(&q, NOW - 85),
            log[2].clone(),
        ];
        assert_eq!(
            answer(&used, d, "old"),
            GateDecision::Blocked(BlockReason::AlreadyUsed)
        );
        let denied = [q.clone(), w.no(false, &q, NOW - 90), log[2].clone()];
        assert_eq!(
            answer(&denied, d, "old"),
            GateDecision::Blocked(BlockReason::Denied)
        );
        let waiting = [q.clone(), log[2].clone()];
        assert_eq!(
            answer(&waiting, d, "old"),
            GateDecision::Blocked(BlockReason::OlderVersion)
        );
        // the line does it, also when it does not count any more: whoever takes its signer out does not open the old question again
        let mut forged = log[2].clone();
        forged.sig = log[1].sig.clone();
        let log = [log[0].clone(), log[1].clone(), forged];
        assert_eq!(refused(&log, d), vec![(2, RejectReason::BadSignature)]);
        assert_eq!(
            answer(&log, d, "old"),
            GateDecision::Blocked(BlockReason::OlderVersion)
        );
    }
}

#[test]
fn r2_an_event_of_an_older_version_after_one_of_version_3_is_refused() {
    let w = world();
    for older in [1, 2] {
        let q = w.ask(older, "old", NOW - 100);
        let log = [
            q.clone(),
            w.ask(3, "new", NOW - 90),
            w.yes(false, &q, NOW - 80),
            w.no(true, &q, NOW - 80),
            w.used(&q, NOW - 70),
            w.ask(older, "later", NOW - 60),
        ];
        let want: Vec<_> = (2..6).map(|i| (i, RejectReason::OlderVersion)).collect();
        assert_eq!(refused(&log, &w.f.dir), want, "version {older}");
    }
    // versions 1 and 2 beside each other: as before
    let (one, two) = (w.ask(1, "a", NOW - 100), w.ask(2, "b", NOW - 100));
    let log = [
        one.clone(),
        two.clone(),
        w.yes(false, &one, NOW - 90),
        w.yes(false, &two, NOW - 90),
    ];
    assert!(refused(&log, &w.f.dir).is_empty());
    assert!(open(&answer(&log, &w.f.dir, "a")) && open(&answer(&log, &w.f.dir, "b")));
}

fn revoked(d: &Directory, id: &str, at: usize) -> Directory {
    let mut d = d.clone();
    d.actors.get_mut(id).unwrap().revoked_at = Some(at);
    d
}

fn class_dropped(d: &Directory, id: &str) -> Directory {
    let mut d = d.clone();
    d.actors.get_mut(id).unwrap().may_approve.clear();
    d
}

#[test]
fn r7_a_question_with_an_event_that_stopped_counting_stays_shut_and_says_which() {
    let w = world();
    let (f, d) = (&w.f, &w.f.dir);
    let (owner, asker) = (f.owner_id.as_str(), f.requester_id.as_str());
    let q = w.ask(3, "s", NOW - 100);
    let used = vec![q.clone(), w.yes(false, &q, NOW - 90), w.used(&q, NOW - 80)];
    let denied = vec![q.clone(), w.no(false, &q, NOW - 90)];
    let attested = vec![q.clone(), w.attested(&q, NOW - 90)];
    let mut unnamed = d.clone();
    unnamed
        .actors
        .get_mut(&f.reviewer_id)
        .unwrap()
        .may_attest_for
        .clear();
    use RejectReason::{AttestationNotPermitted, NotAllowedApprover, RevokedKey, UnknownActor};
    let cases = [
        (
            "a use whose asker is revoked from its use",
            &used,
            revoked(d, asker, 2),
            2,
            RevokedKey,
        ),
        (
            "a use whose asker is revoked from the approval",
            &used,
            revoked(d, asker, 1),
            2,
            RevokedKey,
        ),
        (
            "a used approval whose signer is revoked",
            &used,
            revoked(d, owner, 1),
            1,
            RevokedKey,
        ),
        (
            "a used approval whose signer lost the class",
            &used,
            class_dropped(d, owner),
            1,
            NotAllowedApprover,
        ),
        (
            "a used approval whose signer is taken out",
            &used,
            w.without(&[owner]),
            1,
            UnknownActor,
        ),
        (
            "a denial whose signer is revoked",
            &denied,
            revoked(d, owner, 1),
            1,
            RevokedKey,
        ),
        (
            "a denial whose signer lost the class",
            &denied,
            class_dropped(d, owner),
            1,
            NotAllowedApprover,
        ),
        (
            "a denial whose signer is taken out",
            &denied,
            w.without(&[owner]),
            1,
            UnknownActor,
        ),
        (
            "an attester taken out",
            &attested,
            w.without(&[&f.reviewer_id]),
            1,
            UnknownActor,
        ),
        (
            "a human taken out",
            &attested,
            w.without(&[&f.principal_id]),
            1,
            AttestationNotPermitted,
        ),
        (
            "a human revoked",
            &attested,
            revoked(d, &f.principal_id, 1),
            1,
            RevokedKey,
        ),
        (
            "an attester who lost the name",
            &attested,
            unnamed,
            1,
            AttestationNotPermitted,
        ),
    ];
    for (what, log, after, index, reason) in cases {
        let id = &q.event.request_id;
        assert_eq!(
            replay(&log_with(log), d, NOW).unsettled_by(id),
            None,
            "{what}"
        );
        let s = replay(&log_with(log), &after, NOW);
        // the approval or the denial gone, the request waits for one; the use gone, it would be open
        let why = if index == 2 {
            BlockReason::Unsettled
        } else {
            BlockReason::Pending
        };
        let shut = check(&s, CLASS, &subject("s"), NOW, &policy_all());
        assert_eq!(shut, GateDecision::Blocked(why), "{what}");
        assert_eq!(
            s.unsettled_by(id),
            Some(&Rejected { index, reason }),
            "{what}"
        );
        // where another approver's word stands after it, and then another use, they open nothing
        let mut more = log.clone();
        more.push(w.yes(true, &q, NOW - 70));
        assert_eq!(
            answer(&more, &after, "s"),
            GateDecision::Blocked(BlockReason::Unsettled),
            "{what}"
        );
        more.push(w.used(&q, NOW - 60));
        assert!(!open(&answer(&more, &after, "s")), "{what}");
    }
}

#[test]
fn r8_a_denial_is_still_taken_there_and_the_question_asked_anew_is_another_one() {
    let w = world();
    let (f, d) = (&w.f, &w.f.dir);
    let out = w.without(&[&f.owner_id]);
    let q = w.ask(3, "s", NOW - 100);
    // approved; the approver taken out; denied by another; the approver put back
    let log = [
        q.clone(),
        w.yes(false, &q, NOW - 90),
        w.no(true, &q, NOW - 80),
    ];
    assert_eq!(refused(&log, &out), vec![(1, RejectReason::UnknownActor)]);
    assert_eq!(
        answer(&log, &out, "s"),
        GateDecision::Blocked(BlockReason::Denied)
    );
    assert_eq!(refused(&log, d), vec![(2, RejectReason::Superseded)]);
    assert_eq!(
        answer(&log, d, "s"),
        GateDecision::Blocked(BlockReason::Unsettled)
    );
    let again = w.ask(3, "s", NOW - 50);
    let log = [
        q.clone(),
        w.no(false, &q, NOW - 90),
        again.clone(),
        w.yes(true, &again, NOW - 40),
    ];
    assert!(open(&answer(&log, &out, "s")));
    // an event that names no question of this log shuts nothing
    let other = w.ask(3, "elsewhere", NOW - 100);
    let log = [
        w.no(false, &other, NOW - 90),
        q.clone(),
        w.yes(true, &q, NOW - 80),
    ];
    assert!(open(&answer(&log, &out, "s")));
}

/// Over random logs and random changes of the directory that only take something away: nothing is open after one that was not open before, and
/// what was denied or used is not open.
#[test]
fn r9_a_change_that_takes_something_away_never_opens_anything() {
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n) as usize
    };
    let w = world();
    let f = &w.f;
    let ids: [&str; 5] = [
        &f.requester_id,
        &f.owner_id,
        &w.second_id,
        &f.reviewer_id,
        &f.principal_id,
    ];
    let words = ["w0", "w1", "w2", "w3"];
    let (mut both, mut shut) = (0, 0);
    for round in 0..60 {
        // as a node writes it: an event that does not count when it comes is not recorded
        let mut asked: Vec<(&str, SignedEvent)> = Vec::new();
        let mut log: Vec<SignedEvent> = Vec::new();
        for step in 0..16 {
            let ts = NOW - 1_000 + step * 10;
            let e = if asked.is_empty() || (asked.len() < 4 && next(4) == 0) {
                let q = w.ask(if next(3) == 0 { 2 } else { 3 }, words[asked.len()], ts);
                asked.push((words[asked.len()], q.clone()));
                q
            } else {
                let q = asked[next(asked.len() as u64)].1.clone();
                match next(6) {
                    0 | 1 => w.yes(false, &q, ts),
                    2 => w.yes(true, &q, ts),
                    3 => w.no(next(2) == 0, &q, ts),
                    4 => w.attested(&q, ts),
                    _ => w.used(&q, ts),
                }
            };
            log.push(e);
            if !refused(&log, &f.dir).is_empty() {
                log.pop();
            }
        }
        let all = replay(&log_with(&log), &f.dir, NOW);
        for _ in 0..30 {
            let mut d = f.dir.clone();
            for _ in 0..=next(2) {
                let id = ids[next(5)];
                match next(4) {
                    0 => {
                        d.actors.remove(id);
                    }
                    1 | 2 => {
                        if let Some(a) = d.actors.get_mut(id) {
                            a.revoked_at = Some(next(log.len() as u64 + 1));
                        }
                    }
                    _ => {
                        if let Some(a) = d.actors.get_mut(id) {
                            a.may_approve.clear();
                            a.may_attest_for.clear();
                        }
                    }
                }
            }
            let s = replay(&log_with(&log), &d, NOW);
            for (word, _) in &asked {
                let ask = |s: &State| check(s, CLASS, &subject(word), NOW, &policy_all());
                let (before, after) = (ask(&all), ask(&s));
                assert!(
                    !open(&after) || open(&before),
                    "round {round}, {word}: {before:?} became {after:?}"
                );
                both += usize::from(open(&before) && open(&after));
                shut += usize::from(open(&before) && !open(&after));
            }
        }
        assert_eq!(replay(&log_with(&log), &f.dir, NOW), all, "put back");
    }
    assert!(
        shut > 50 && both > 50,
        "the logs show too little: {shut} shut, {both} open before and after"
    );
}
