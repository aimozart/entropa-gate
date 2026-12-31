//! A node judges the time of every approval event before it records it. An event in its ledger that is dated ahead of its clock therefore says that
//! the clock was set back: nothing is open and only a denial is taken, until the clock is right again. Fixed keys and synthetic data.
#![cfg(unix)] // Unix only: makes node keys, and key files are refused off Unix
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_approvals::{
    check, encode, key_id, node_id, sign, ActionClass, Actor, AttestationPolicy, BlockReason,
    Directory, Event, GateDecision, ReasonCode, Role, MAX_SKEW_SECS,
};
use entropa_core::Probe;
use entropa_gate::work::{
    approvals_state, configure, read_approvals, record_approval, set_directory, WorkError,
};
use std::path::PathBuf;

const NOW: u64 = 1_800_000_000;
const HOUR: u64 = 3_600;

fn hash(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}

struct Node {
    _t: tempfile::TempDir,
    dir: PathBuf,
    id: String,
    bob: Probe,
    human: Probe,
}
impl Node {
    fn new() -> Node {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("node");
        entropa_gate::keys::init(&dir).unwrap();
        configure(&dir, &Probe::spawn().pubkey_hex(), "work-node", &[]).unwrap();
        let public = std::fs::read_to_string(dir.join("node.pub")).unwrap();
        let key = |n| Probe::from_signing_key_hex(&hash(n)).unwrap();
        let n = Node {
            id: node_id(public.trim()),
            _t: t,
            dir,
            bob: key(0xb1),
            human: key(0xc1),
        };
        let mut d = Directory::new();
        for (k, role, may_approve) in [
            (&n.bob, Role::Ai, vec![]),
            (&n.human, Role::Human, vec![ActionClass::Merge]),
        ] {
            d.add(Actor {
                pubkey_hex: k.pubkey_hex(),
                role,
                may_approve,
                may_attest_for: vec![],
                revoked_at: None,
            });
        }
        set_directory(&n.dir, &d).unwrap();
        n
    }
    fn ask(&self, subject: u8, at: u64) -> Event {
        let (bob, class) = (key_id(&self.bob.pubkey_hex()), ActionClass::Merge);
        Event::request_v3(&self.id, &bob, at, class, &hash(subject), "work", HOUR)
    }
    /// Gives the node, whose clock says `now`, the event of `kind` on `ask`, dated `at`.
    fn send(&self, kind: &str, ask: &Event, at: u64, now: u64) -> Result<u64, WorkError> {
        let (bob, human) = (
            key_id(&self.bob.pubkey_hex()),
            key_id(&self.human.pubkey_hex()),
        );
        let (k, e) = match kind {
            "request" => (&self.bob, Ok(ask.clone())),
            "approve" => (
                &self.human,
                Event::approve_request(ask, &human, at, None, None),
            ),
            "deny" => {
                let no = ReasonCode::TooRisky;
                (
                    &self.human,
                    Event::deny_request(ask, &human, at, no, None, None),
                )
            }
            _ => (&self.bob, Event::consume_request(ask, &bob, at)),
        };
        let e = encode(&sign(k, &e.unwrap()).unwrap()).unwrap();
        record_approval(&self.dir, &e, now)
    }
    fn gate(&self, subject: u8, now: u64) -> Result<GateDecision, String> {
        let policy = AttestationPolicy {
            accepted_for: vec![],
        };
        let state = approvals_state(&self.dir, now).map_err(|e| e.to_string())?;
        Ok(check(
            &state,
            ActionClass::Merge,
            &hash(subject),
            now,
            &policy,
        ))
    }
    fn open(&self, subject: u8, now: u64) -> bool {
        matches!(self.gate(subject, now), Ok(GateDecision::Allowed { .. }))
    }
}
/// What a node whose clock is behind answers, whoever asks and by whatever way.
fn behind(answer: &str) {
    assert!(
        answer.contains("this node's clock is behind its approvals ledger"),
        "{answer}"
    );
    assert!(answer.contains("set the clock"), "{answer}");
}
fn door(r: Result<u64, WorkError>) -> String {
    match r {
        Err(WorkError::Io(m)) => m,
        other => panic!("{other:?}"),
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ck1_an_approval_that_ran_out_is_not_open_again_by_a_clock_set_back() {
    let n = Node::new();
    let (old, later) = (n.ask(1, NOW), n.ask(2, NOW + 2 * HOUR));
    n.send("request", &old, NOW, NOW).unwrap();
    n.send("approve", &old, NOW + 1, NOW + 1).unwrap();
    let t = NOW + 2 * HOUR;
    n.send("request", &later, t, t).unwrap();
    assert_eq!(
        n.gate(1, t),
        Ok(GateDecision::Blocked(BlockReason::Expired))
    );

    let back = NOW + 100;
    behind(&n.gate(1, back).unwrap_err());
    behind(&door(n.send("consume", &old, back, back)));
    assert_eq!(read_approvals(&n.dir).unwrap().len(), 3, "nothing recorded");

    // the clock right again: as before, and the ledger was not touched
    assert_eq!(
        n.gate(1, t),
        Ok(GateDecision::Blocked(BlockReason::Expired))
    );
    n.send("approve", &later, t + 1, t + 1).unwrap();
    assert!(n.open(2, t + 2));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ck2_an_event_dated_ahead_by_no_more_than_is_allowed_shuts_nobody() {
    let n = Node::new();
    let ask = n.ask(1, NOW);
    n.send("request", &ask, NOW, NOW).unwrap();
    n.send("approve", &ask, NOW, NOW).unwrap();
    let ahead = n.ask(2, NOW + MAX_SKEW_SECS);
    n.send("request", &ahead, NOW + MAX_SKEW_SECS, NOW).unwrap();
    assert!(n.open(1, NOW));
    // one second more behind it is no longer the clock that took it
    behind(&n.gate(1, NOW - 1).unwrap_err());
    // and one dated further ahead is refused by its own time, as the clock here is right
    let too_far = n.ask(3, NOW + MAX_SKEW_SECS + 1);
    let r = n.send("request", &too_far, NOW + MAX_SKEW_SECS + 1, NOW);
    assert!(matches!(r, Err(WorkError::Refused("clock_ahead"))), "{r:?}");
    assert!(n.send("consume", &ask, NOW, NOW).is_ok());
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ck3_a_denial_is_taken_while_the_clock_is_behind() {
    let n = Node::new();
    let (a, later) = (n.ask(1, NOW), n.ask(2, NOW + HOUR));
    n.send("request", &a, NOW, NOW).unwrap();
    n.send("request", &later, NOW + HOUR, NOW + HOUR).unwrap();
    let back = NOW + 10;
    assert_eq!(n.send("deny", &a, back, back).ok(), Some(2));
    let t = NOW + HOUR + 1;
    assert_eq!(n.gate(1, t), Ok(GateDecision::Blocked(BlockReason::Denied)));
    // one dated by a right clock cannot count by this one, and the answer names the clock that is wrong
    behind(&door(n.send("deny", &later, t, back)));
    assert_eq!(n.send("deny", &later, t, t).ok(), Some(3));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ck4_the_door_and_the_reader_give_the_same_answer() {
    let n = Node::new();
    let (a, later) = (n.ask(1, NOW), n.ask(2, NOW + HOUR));
    n.send("request", &a, NOW, NOW).unwrap();
    n.send("request", &later, NOW + HOUR, NOW + HOUR).unwrap();
    let back = NOW + 10;
    let read = n.gate(1, back).unwrap_err();
    behind(&read);
    assert!(
        read.contains("record 1 is dated 2027-01-15 09:00:00 UTC"),
        "{read}"
    );
    for (kind, ask, at) in [
        ("request", &n.ask(3, back), back),
        ("approve", &a, back),
        ("consume", &a, back),
        // too old by the ledger, and yet the clock is the reason
        ("approve", &a, NOW - HOUR),
    ] {
        assert_eq!(door(n.send(kind, ask, at, back)), read, "{kind}");
    }
}
