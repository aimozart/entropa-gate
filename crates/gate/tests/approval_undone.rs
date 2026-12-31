//! A change of the approvals directory that only takes something away (a key revoked from a lower record number, a class dropped, an entry taken
//! out) must not open a request again that was used or denied: an event that stops counting is no reason to act.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod in_version_3;
use entropa_approvals::{
    check, encode as encode_approval, node_id, sign as sign_approval, ActionClass, Actor,
    AttestationPolicy, BlockReason, Directory, Event as ApprovalEvent, GateDecision, ReasonCode,
    Role,
};
use entropa_core::Probe;
use entropa_gate::work::{approvals_state, configure, record_approval, set_directory, WorkError};
use in_version_3::InVersion3;
use std::path::{Path, PathBuf};

const NOW: u64 = 1_800_000_000;
const H1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// The people who sign: bob asks, the human approves, the executor consumes. Fixed keys, so two nodes can share them.
struct People {
    bob: Probe,
    human: Probe,
    bob_id: String,
    human_id: String,
}
fn people(seed: &str) -> People {
    let bob = Probe::from_signing_key_hex(&format!("b{seed}").repeat(32)[..64]).unwrap();
    let human = Probe::from_signing_key_hex(&format!("c{seed}").repeat(32)[..64]).unwrap();
    People {
        bob_id: entropa_approvals::key_id(&bob.pubkey_hex()),
        human_id: entropa_approvals::key_id(&human.pubkey_hex()),
        bob,
        human,
    }
}
fn directory(p: &People) -> Directory {
    let mut d = Directory::new();
    d.add(Actor {
        pubkey_hex: p.bob.pubkey_hex(),
        role: Role::Ai,
        may_approve: vec![],
        may_attest_for: vec![],
        revoked_at: None,
    });
    d.add(Actor {
        pubkey_hex: p.human.pubkey_hex(),
        role: Role::Human,
        may_approve: vec![ActionClass::Merge],
        may_attest_for: vec![],
        revoked_at: None,
    });
    d
}
struct Node {
    _t: tempfile::TempDir,
    dir: PathBuf,
}
fn node(p: &People) -> Node {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("node");
    entropa_gate::keys::init(&dir).unwrap();
    // configuring the node writes node.pub, the public key a request's node id is computed from
    configure(&dir, &Probe::spawn().pubkey_hex(), "work-node", &[]).unwrap();
    set_directory(&dir, &directory(p)).unwrap();
    Node { _t: t, dir }
}
fn id_of(dir: &Path) -> String {
    node_id(
        std::fs::read_to_string(dir.join("node.pub"))
            .unwrap()
            .trim(),
    )
}
fn signed(k: &Probe, e: &ApprovalEvent) -> String {
    encode_approval(&sign_approval(k, e).unwrap()).unwrap()
}
/// A request for `node` and the human's approval of it, as the two signed payloads.
fn pair(p: &People, node: &str) -> (String, String, String) {
    let ask = ApprovalEvent::request_v3(node, &p.bob_id, NOW, ActionClass::Merge, H1, "work", 3600);
    let yes = ApprovalEvent::approve(&p.human_id, NOW + 1, &ask.request_id, None, None).v3();
    (signed(&p.bob, &ask), signed(&p.human, &yes), ask.request_id)
}
fn merge_allowed(dir: &Path, now: u64) -> GateDecision {
    let st = approvals_state(dir, now).unwrap();
    check(
        &st,
        ActionClass::Merge,
        H1,
        now,
        &AttestationPolicy {
            accepted_for: vec![],
        },
    )
}
/// One node with a request of bob's, answered and maybe used, and a second approver from the start.
struct Asked {
    p: People,
    second: Probe,
    a: Node,
    id: String,
    /// The gate's reason before the change.
    first: BlockReason,
}

fn both(p: &People, second: &Probe) -> Directory {
    let mut d = directory(p);
    let mut entry = d.actors[&p.human_id].clone();
    entry.pubkey_hex = second.pubkey_hex();
    d.add(entry);
    d
}

/// Records: request 0, the human's answer 1, and bob's use 2 when it was approved.
fn asked(approved: bool) -> Asked {
    let (p, second) = (people("1"), Probe::spawn());
    let a = node(&p);
    set_directory(&a.dir, &both(&p, &second)).unwrap();
    let (ask, yes, id) = pair(&p, &id_of(&a.dir));
    let first = if approved {
        BlockReason::AlreadyUsed
    } else {
        BlockReason::Denied
    };
    let x = Asked {
        p,
        second,
        a,
        id,
        first,
    };
    x.record(&ask, NOW).unwrap();
    if approved {
        x.record(&yes, NOW + 1).unwrap();
        x.record(&x.usage(NOW + 2), NOW + 2).unwrap();
    } else {
        let no = ApprovalEvent::deny(
            &x.p.human_id,
            NOW + 1,
            &x.id,
            ReasonCode::TooRisky,
            None,
            None,
        );
        x.record(&signed(&x.p.human, &no.v3()), NOW + 1).unwrap();
    }
    assert_eq!(
        merge_allowed(&x.a.dir, NOW + 3),
        GateDecision::Blocked(first),
        "setup"
    );
    x
}

impl Asked {
    fn record(&self, event: &str, now: u64) -> Result<u64, WorkError> {
        record_approval(&self.a.dir, event, now)
    }
    fn usage(&self, t: u64) -> String {
        signed(
            &self.p.bob,
            &ApprovalEvent::consume(&self.p.bob_id, t, &self.id).v3(),
        )
    }
    fn change(&self, f: impl Fn(&People, &mut Directory)) {
        let mut d = both(&self.p, &self.second);
        f(&self.p, &mut d);
        set_directory(&self.a.dir, &d).unwrap();
    }
    /// After the change the request is shut, and neither another approver's word nor another use opens it or counts.
    fn stays_shut(&self, what: &str) {
        let shut = |now, after: &str| {
            let got = merge_allowed(&self.a.dir, now);
            assert!(
                matches!(got, GateDecision::Blocked(_)),
                "{what}, {after}: {got:?}"
            );
        };
        shut(NOW + 4, "the directory changed");
        assert!(
            self.record(&self.usage(NOW + 5), NOW + 5).is_err(),
            "{what}: used again"
        );
        let other = entropa_approvals::key_id(&self.second.pubkey_hex());
        let yes = ApprovalEvent::approve(&other, NOW + 6, &self.id, None, None).v3();
        let taken = self.record(&signed(&self.second, &yes), NOW + 6);
        shut(NOW + 7, "another approver approved");
        assert!(taken.is_err(), "{what}: the other approval was recorded");
        assert!(
            self.record(&self.usage(NOW + 8), NOW + 8).is_err(),
            "{what}: used twice"
        );
        shut(NOW + 9, "used again");
        // the change undone: exactly what it was
        self.change(|_, _| ());
        assert_eq!(
            merge_allowed(&self.a.dir, NOW + 9),
            GateDecision::Blocked(self.first),
            "{what}, the change undone"
        );
    }
}

fn revoke(d: &mut Directory, id: &str, at: usize) {
    d.actors.get_mut(id).unwrap().revoked_at = Some(at);
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ru1_a_used_approval_stays_used_when_the_requester_is_revoked_from_its_use_or_before() {
    for at in [2, 1, 0] {
        let x = asked(true);
        x.change(|p, d| revoke(d, &p.bob_id, at));
        x.stays_shut(&format!("the requester revoked from {at}"));
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ru2_a_used_approval_stays_used_when_its_approver_is_revoked_from_it_or_before() {
    for at in [1, 0] {
        let x = asked(true);
        x.change(|p, d| revoke(d, &p.human_id, at));
        x.stays_shut(&format!("the approver revoked from {at}"));
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ru3_a_used_approval_stays_used_when_its_approver_loses_the_class() {
    let x = asked(true);
    x.change(|p, d| d.actors.get_mut(&p.human_id).unwrap().may_approve.clear());
    x.stays_shut("the class dropped");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ru4_a_used_approval_stays_used_when_its_approver_is_taken_out() {
    let x = asked(true);
    x.change(|p, d| {
        d.actors.remove(&p.human_id);
    });
    x.stays_shut("the approver taken out");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ru5_a_denied_request_stays_denied_when_its_denier_is_revoked_from_it() {
    let x = asked(false);
    x.change(|p, d| revoke(d, &p.human_id, 1));
    x.stays_shut("the denier revoked");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ru6_a_denied_request_stays_denied_when_its_denier_loses_the_class() {
    let x = asked(false);
    x.change(|p, d| d.actors.get_mut(&p.human_id).unwrap().may_approve.clear());
    x.stays_shut("the class dropped");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ru7_a_denied_request_stays_denied_when_its_denier_is_taken_out() {
    let x = asked(false);
    x.change(|p, d| {
        d.actors.remove(&p.human_id);
    });
    x.stays_shut("the denier taken out");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ru8_a_change_that_leaves_every_event_of_a_request_counting_changes_no_answer() {
    // revoked from after what the key signed; the reason stays the same word too
    let x = asked(true);
    x.change(|p, d| {
        revoke(d, &p.bob_id, 3);
        revoke(d, &p.human_id, 2);
    });
    assert_eq!(
        merge_allowed(&x.a.dir, NOW + 4),
        GateDecision::Blocked(BlockReason::AlreadyUsed)
    );
    let x = asked(false);
    x.change(|p, d| revoke(d, &p.human_id, 2));
    assert_eq!(
        merge_allowed(&x.a.dir, NOW + 4),
        GateDecision::Blocked(BlockReason::Denied)
    );
}

/// Every event still counts, and yet an approval that is not used is shut when its approver leaves, also in good order: by a reason of its own.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ru14_an_unused_approval_is_shut_when_its_approver_leaves_in_good_order() {
    let (p, second) = (people("1"), Probe::spawn());
    let a = node(&p);
    set_directory(&a.dir, &both(&p, &second)).unwrap();
    let (ask, yes, _) = pair(&p, &id_of(&a.dir));
    record_approval(&a.dir, &ask, NOW).unwrap();
    record_approval(&a.dir, &yes, NOW + 1).unwrap();
    let mut d = both(&p, &second);
    revoke(&mut d, &p.human_id, 2);
    set_directory(&a.dir, &d).unwrap();
    assert_eq!(
        merge_allowed(&a.dir, NOW + 4),
        GateDecision::Blocked(BlockReason::ApproverRevoked)
    );
}

/// No change of the directory at all: whoever asks with a clock that stands between the approval and the use does not see the use yet.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ru9_a_used_approval_is_shut_for_an_asker_whose_clock_is_behind_its_use() {
    let p = people("1");
    let a = node(&p);
    let (ask, yes, id) = pair(&p, &id_of(&a.dir));
    record_approval(&a.dir, &ask, NOW).unwrap();
    record_approval(&a.dir, &yes, NOW + 1).unwrap();
    let used = ApprovalEvent::consume(&p.bob_id, NOW + 1_000, &id).v3();
    record_approval(&a.dir, &signed(&p.bob, &used), NOW + 1_000).unwrap();
    for behind in [900, 699, 500, 2] {
        if behind == 900 {
            let got = merge_allowed(&a.dir, NOW + behind);
            assert_eq!(got, GateDecision::Blocked(BlockReason::AlreadyUsed));
            continue;
        }
        // further behind than an event may be dated ahead: the node reads nothing as open and says why
        let got = approvals_state(&a.dir, NOW + behind).map(|_| "a state");
        let why = got.expect_err("a clock behind its ledger").to_string();
        assert!(
            why.contains("this node's clock is behind its approvals ledger"),
            "asked at {behind}: {why}"
        );
    }
}

/// A ledger written before: the approver was revoked from its approval before any use, another one approved, and the requester used that. It
/// reads as it always did, record for record.
#[test]
fn ru10_an_old_ledger_with_a_second_approval_after_a_revocation_reads_as_before() {
    let (p, second) = (people("1"), Probe::spawn());
    let mut d = both(&p, &second);
    revoke(&mut d, &p.human_id, 1);
    let other = entropa_approvals::key_id(&second.pubkey_hex());
    let node = node_id(&Probe::spawn().pubkey_hex());
    let ask = ApprovalEvent::request_for_node(
        &node,
        &p.bob_id,
        NOW,
        ActionClass::Merge,
        H1,
        "work",
        3600,
    );
    let id = &ask.request_id;
    let events = [
        (&p.bob, ask.clone()),
        (
            &p.human,
            ApprovalEvent::approve(&p.human_id, NOW + 1, id, None, None).v2(),
        ),
        (
            &second,
            ApprovalEvent::approve(&other, NOW + 2, id, None, None).v2(),
        ),
        (&p.bob, ApprovalEvent::consume(&p.bob_id, NOW + 3, id).v2()),
    ];
    let mut log = entropa_core::transparency_log::TransparencyLog::new();
    for (k, e) in &events {
        entropa_approvals::append_event(&mut log, &sign_approval(*k, e).unwrap()).unwrap();
    }
    let s = entropa_approvals::replay(&log, &d, NOW + 4);
    let rejected: Vec<_> = s.rejected.iter().map(|r| (r.index, r.reason)).collect();
    assert_eq!(rejected, [(1, entropa_approvals::RejectReason::RevokedKey)]);
    let none = AttestationPolicy {
        accepted_for: vec![],
    };
    assert_eq!(
        check(&s, ActionClass::Merge, H1, NOW + 4, &none),
        GateDecision::Blocked(BlockReason::AlreadyUsed)
    );
}

/// What a caller gets at each step when the directory is changed between its question and its use: the use is refused, so it does not act; and when
/// the change is undone the approval is there, unused. A use is recorded first, and the action comes after it.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ru11_a_use_refused_because_the_request_is_unsettled_is_no_leave_to_act() {
    let p = people("1");
    let a = node(&p);
    let (ask, yes, id) = pair(&p, &id_of(&a.dir));
    record_approval(&a.dir, &ask, NOW).unwrap();
    record_approval(&a.dir, &yes, NOW + 1).unwrap();
    let allowed = |now| matches!(merge_allowed(&a.dir, now), GateDecision::Allowed { .. });
    let usage = |t| signed(&p.bob, &ApprovalEvent::consume(&p.bob_id, t, &id).v3());
    assert!(allowed(NOW + 2));
    let mut d = directory(&p);
    revoke(&mut d, &p.human_id, 1);
    set_directory(&a.dir, &d).unwrap();
    assert!(!allowed(NOW + 3));
    let got = record_approval(&a.dir, &usage(NOW + 4), NOW + 4);
    assert!(
        matches!(got, Err(WorkError::Refused("unsettled"))),
        "{got:?}"
    );
    assert_eq!(entropa_gate::work::read_approvals(&a.dir).unwrap().len(), 2);
    set_directory(&a.dir, &directory(&p)).unwrap();
    assert!(allowed(NOW + 5));
    record_approval(&a.dir, &usage(NOW + 6), NOW + 6).unwrap();
    assert!(!allowed(NOW + 7));
}

/// The word at the door for each kind of event on an unsettled request. A denial only takes away, so it is taken there.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ru12_the_door_says_unsettled_for_an_approval_and_a_use_and_takes_a_denial() {
    for approved in [true, false] {
        let x = asked(approved);
        x.change(|p, d| revoke(d, &p.human_id, 1));
        let other = entropa_approvals::key_id(&x.second.pubkey_hex());
        let yes = ApprovalEvent::approve(&other, NOW + 4, &x.id, None, None).v3();
        for (what, event) in [
            ("an approval", signed(&x.second, &yes)),
            ("a use", x.usage(NOW + 4)),
        ] {
            let got = x.record(&event, NOW + 4);
            assert!(
                matches!(got, Err(WorkError::Refused("unsettled"))),
                "{what}: {got:?}"
            );
        }
        let no = ApprovalEvent::deny(&other, NOW + 5, &x.id, ReasonCode::TooRisky, None, None);
        x.record(&signed(&x.second, &no.v3()), NOW + 5).unwrap();
        assert_eq!(
            merge_allowed(&x.a.dir, NOW + 6),
            GateDecision::Blocked(BlockReason::Denied)
        );
        // an event with a fault of its own is told that fault
        let request = x.record(&pair(&x.p, &id_of(&x.a.dir)).0, NOW + 6);
        assert!(
            matches!(request, Err(WorkError::Refused("bad_event"))),
            "{request:?}"
        );
    }
}

/// A stop left a use or a denial without its checkpoint, and the directory was changed before the next event: the node takes nothing. With the
/// directory put back the next event finishes the one that waited, and the change can be made again.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ru13_a_waiting_use_or_denial_whose_signer_was_revoked_is_finished_when_the_directory_is_put_back(
) {
    for approved in [true, false] {
        let x = asked(approved);
        let cps = x.a.dir.join("approvals/checkpoints.log");
        let text = std::fs::read_to_string(&cps).unwrap();
        let lines: Vec<_> = text.split_inclusive('\n').collect();
        std::fs::write(&cps, lines[..lines.len() - 1].concat()).unwrap();
        let of = |d: &mut Directory| {
            let who = if approved { &x.p.bob_id } else { &x.p.human_id };
            revoke(d, who, lines.len() - 1);
        };
        x.change(|_, d| of(d));
        let other = entropa_approvals::key_id(&x.second.pubkey_hex());
        let no = ApprovalEvent::deny(&other, NOW + 4, &x.id, ReasonCode::TooRisky, None, None);
        let next = signed(&x.second, &no.v3());
        for _ in 0..2 {
            let got = x.record(&next, NOW + 4);
            assert!(matches!(got, Err(WorkError::Io(_))), "{got:?}");
            assert!(approvals_state(&x.a.dir, NOW + 4).is_err());
        }
        x.change(|_, _| ());
        // the event itself comes too late, the one that waited is finished
        let got = x.record(&next, NOW + 5);
        assert!(
            matches!(got, Err(WorkError::Refused("superseded"))),
            "{got:?}"
        );
        assert_eq!(
            merge_allowed(&x.a.dir, NOW + 6),
            GateDecision::Blocked(x.first)
        );
        x.change(|_, d| of(d));
        x.stays_shut("the change made again");
    }
}
