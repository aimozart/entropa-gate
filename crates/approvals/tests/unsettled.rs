//! A request with an event that does not count, because the directory was changed after it was recorded or for any other reason, is unsettled:
//! where the gate would answer that the action is allowed, it answers `unsettled`. So a change that only takes something away opens nothing.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;

use common::*;
use entropa_approvals::*;
use entropa_core::transparency_log::{encode_record, TransparencyLog};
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

/// `answer` in the version of the request `to`.
fn signed(k: &Probe, answer: Event, to: &SignedEvent) -> SignedEvent {
    let e = if to.event.version == 2 {
        answer.v2()
    } else {
        answer
    };
    must(sign(k, &e))
}

impl World {
    /// A request of version 1 or 2.
    fn ask(&self, version: u8, word: &str, ts: u64) -> SignedEvent {
        let (id, s) = (&self.f.requester_id, subject(word));
        let e = match version {
            1 => Event::request(id, ts, CLASS, &s, "a", 86_400),
            _ => Event::request_for_node(&self.node, id, ts, CLASS, &s, "a", 86_400),
        };
        must(sign(&self.f.requester, &e))
    }
    fn yes(&self, second: bool, to: &SignedEvent, ts: u64) -> SignedEvent {
        let (k, id) = self.approver(second);
        signed(
            k,
            Event::approve(id, ts, &to.event.request_id, None, None),
            to,
        )
    }
    fn no(&self, second: bool, to: &SignedEvent, ts: u64) -> SignedEvent {
        let (k, id) = self.approver(second);
        let e = Event::deny(id, ts, &to.event.request_id, ReasonCode::Other, None, None);
        signed(k, e, to)
    }
    fn attested(&self, to: &SignedEvent, ts: u64) -> SignedEvent {
        let (f, basis) = (&self.f, subject("chat"));
        let (by, of) = (&f.reviewer_id, Some(f.principal_id.as_str()));
        let e = Event::approve(by, ts, &to.event.request_id, of, Some(&basis));
        signed(&f.reviewer, e, to)
    }
    fn used(&self, of: &SignedEvent, ts: u64) -> SignedEvent {
        let e = Event::consume(&self.f.requester_id, ts, &of.event.request_id);
        signed(&self.f.requester, e, of)
    }
    fn approver(&self, second: bool) -> (&Probe, &str) {
        if second {
            (&self.second, &self.second_id)
        } else {
            (&self.f.owner, &self.f.owner_id)
        }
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

fn revoked(d: &Directory, id: &str, at: usize) -> Directory {
    let mut d = d.clone();
    d.actors.get_mut(id).unwrap().revoked_at = Some(at);
    d
}

const UNSETTLED: GateDecision = GateDecision::Blocked(BlockReason::Unsettled);

#[test]
fn us1_what_was_used_or_denied_is_not_opened_by_a_change_that_takes_something_away() {
    let w = world();
    let (f, d) = (&w.f, &w.f.dir);
    let mut classless = d.clone();
    let owner = classless.actors.get_mut(&f.owner_id).unwrap();
    owner.may_approve.clear();
    let mut gone = d.clone();
    gone.actors.remove(&f.owner_id).unwrap();
    use RejectReason::{NotAllowedApprover, RevokedKey, UnknownActor};
    for version in [1, 2] {
        let q = w.ask(version, "s", NOW - 100);
        let used = vec![q.clone(), w.yes(false, &q, NOW - 90), w.used(&q, NOW - 80)];
        let denied = vec![q.clone(), w.no(false, &q, NOW - 90)];
        // the last two entries: the record that stops counting, and why
        for (what, log, after, index, reason) in [
            (
                "the asker revoked",
                &used,
                revoked(d, &f.requester_id, 2),
                2,
                RevokedKey,
            ),
            (
                "the approver revoked",
                &used,
                revoked(d, &f.owner_id, 1),
                1,
                RevokedKey,
            ),
            (
                "the approver without the class",
                &used,
                classless.clone(),
                1,
                NotAllowedApprover,
            ),
            (
                "the approver taken out",
                &used,
                gone.clone(),
                1,
                UnknownActor,
            ),
            (
                "the denier revoked",
                &denied,
                revoked(d, &f.owner_id, 1),
                1,
                RevokedKey,
            ),
            (
                "the denier without the class",
                &denied,
                classless.clone(),
                1,
                NotAllowedApprover,
            ),
            (
                "the denier taken out",
                &denied,
                gone.clone(),
                1,
                UnknownActor,
            ),
        ] {
            let what = format!("version {version}, {what}");
            let id = &q.event.request_id;
            assert_eq!(
                replay(&log_with(log), d, NOW).unsettled_by(id),
                None,
                "{what}"
            );
            let mut more = log.clone();
            assert!(!open(&answer(&more, &after, "s")), "{what}");
            // another approver's word after it would open it
            if index == 1 {
                more.push(w.yes(true, &q, NOW - 70));
            }
            assert_eq!(answer(&more, &after, "s"), UNSETTLED, "{what}");
            let s = replay(&log_with(&more), &after, NOW);
            assert_eq!(
                s.unsettled_by(id),
                Some(&Rejected { index, reason }),
                "{what}"
            );
        }
    }
}

/// The reason turns only where the answer was `Allowed`: every other answer is the one it was.
#[test]
fn us2_an_answer_that_was_shut_keeps_its_reason() {
    let w = world();
    let (f, d) = (&w.f, &w.f.dir);
    for version in [1, 2] {
        let q = w.ask(version, "s", NOW - 100);
        // an answer by somebody who may not give one stands in the log too
        let stray = signed(
            &f.requester,
            Event::approve(&f.requester_id, NOW - 95, &q.event.request_id, None, None),
            &q,
        );
        let mut log = vec![q.clone(), stray];
        let asked = |log: &[SignedEvent], now| {
            check(
                &replay(&log_with(log), d, NOW),
                CLASS,
                &subject("s"),
                now,
                &policy_all(),
            )
        };
        assert_eq!(
            asked(&log, NOW),
            GateDecision::Blocked(BlockReason::Pending)
        );
        let mut denied = log.clone();
        denied.push(w.no(false, &q, NOW - 90));
        assert_eq!(
            asked(&denied, NOW),
            GateDecision::Blocked(BlockReason::Denied)
        );
        log.push(w.yes(false, &q, NOW - 90));
        assert_eq!(asked(&log, NOW), UNSETTLED, "version {version}");
        assert_eq!(
            asked(&log, NOW + 90_000),
            GateDecision::Blocked(BlockReason::Expired)
        );
        // asked anew it is another request
        let again = w.ask(version, "s", NOW - 50);
        let mut anew = log.clone();
        anew.extend([again.clone(), w.yes(false, &again, NOW - 40)]);
        assert!(open(&asked(&anew, NOW)), "version {version}");
        log.push(w.used(&q, NOW - 80));
        assert_eq!(
            asked(&log, NOW),
            GateDecision::Blocked(BlockReason::AlreadyUsed)
        );
    }
}

#[test]
fn us3_an_event_under_a_wrong_label_unsettles_and_one_that_names_no_request_here_does_not() {
    let w = world();
    let d = &w.f.dir;
    for version in [1, 2] {
        let q = w.ask(version, "s", NOW - 100);
        let good = [q.clone(), w.yes(false, &q, NOW - 90)];
        let with = |payload: &str, label: &str| {
            let mut log: TransparencyLog = log_with(&good);
            log.append(&encode_record(payload, Some(label)).unwrap());
            let s = replay(&log, d, NOW);
            assert_eq!(s.rejected.len(), 1, "{label}");
            check(&s, CLASS, &subject("s"), NOW, &policy_all())
        };
        let used = encode(&w.used(&q, NOW - 80)).unwrap();
        assert_eq!(with(&used, "approval.deny"), UNSETTLED, "version {version}");
        // nobody can say whom it names
        assert!(open(&with("{}", "approval.consume")), "version {version}");
        let other = w.ask(version, "elsewhere", NOW - 100);
        let other = encode(&w.yes(false, &other, NOW - 80)).unwrap();
        assert!(open(&with(&other, "approval.approve")), "version {version}");
    }
}

/// Over random logs and random changes of the directory that only take something away: nothing is open after one that was not open before, and
/// what was denied or used is not open.
#[test]
fn us4_a_change_that_takes_something_away_never_opens_anything() {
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
                let q = w.ask(1 + next(2) as u8, words[asked.len()], ts);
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
