//! The approvals writer bounds an event's own time from below: a decision or consume is refused when its time is more than
//! the clock-skew allowance (300 s) before the node's clock, or before the newest event already recorded. Replay of a log
//! written before this is unchanged.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_approvals::{
    check, encode as encode_approval, node_id, sign as sign_approval, ActionClass, Actor,
    AttestationPolicy, Directory, Event as ApprovalEvent, GateDecision, ReasonCode, Role,
};
use entropa_core::Probe;
use entropa_gate::work::{approvals_state, configure, record_approval, set_directory, WorkError};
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
fn refused(r: Result<u64, WorkError>) -> &'static str {
    match r {
        Err(WorkError::Refused(c)) => c,
        other => panic!("not a refusal: {other:?}"),
    }
}
const SKEW: u64 = 300;
/// A request at NOW valid for an hour, recorded at NOW, and its id.
fn asked(p: &People, n: &Node) -> String {
    let ask = ApprovalEvent::request_for_node(
        &id_of(&n.dir),
        &p.bob_id,
        NOW,
        ActionClass::Merge,
        H1,
        "work",
        3600,
    );
    record_approval(&n.dir, &signed(&p.bob, &ask), NOW).unwrap();
    ask.request_id
}
fn approve(p: &People, rid: &str, ts: u64) -> String {
    signed(
        &p.human,
        &ApprovalEvent::approve(&p.human_id, ts, rid, None, None).v2(),
    )
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn at1_a_decision_older_than_the_node_clock_by_more_than_the_skew_is_refused_with_nothing_newer_logged(
) {
    let p = people("1");
    let n = node(&p);
    let rid = asked(&p, &n);
    // written at NOW + 2000, claiming NOW + 10 (inside the request's window); nothing newer is in the log
    assert_eq!(
        refused(record_approval(
            &n.dir,
            &approve(&p, &rid, NOW + 10),
            NOW + 2000
        )),
        "time_too_old"
    );
    assert!(
        !matches!(
            merge_allowed(&n.dir, NOW + 2000),
            GateDecision::Allowed { .. }
        ),
        "nothing was recorded"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn at2_the_now_bound_takes_exactly_the_skew_and_refuses_one_second_more() {
    let p = people("2");
    let n = node(&p);
    let rid = asked(&p, &n);
    let late = NOW + 1000;
    assert_eq!(
        refused(record_approval(
            &n.dir,
            &approve(&p, &rid, late - SKEW - 1),
            late
        )),
        "time_too_old",
        "301 s before the node clock"
    );
    assert!(
        record_approval(&n.dir, &approve(&p, &rid, late - SKEW), late).is_ok(),
        "exactly 300 s before the node clock is taken"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn at3_a_consume_or_denial_older_than_the_newest_logged_event_by_more_than_the_skew_is_refused() {
    let p = people("3");
    let n = node(&p);
    let rid = asked(&p, &n);
    record_approval(&n.dir, &approve(&p, &rid, NOW + 1000), NOW + 1000).unwrap();
    // the node clock is behind the log (a clock set back): the bar is the clock's, the earlier of the two
    let consume = |ts: u64| signed(&p.bob, &ApprovalEvent::consume(&p.bob_id, ts, &rid).v2());
    assert_eq!(
        refused(record_approval(
            &n.dir,
            &consume(NOW + 800 - SKEW - 1),
            NOW + 800
        )),
        "time_before_log",
        "301 s before the node clock, which is behind the newest logged event"
    );
    // a denial of another request, back-dated against the log, is refused the same way
    let ask2 = ApprovalEvent::request_for_node(
        &id_of(&n.dir),
        &p.bob_id,
        NOW + 1000,
        ActionClass::Merge,
        "bb".repeat(32).as_str(),
        "work",
        3600,
    );
    record_approval(&n.dir, &signed(&p.bob, &ask2), NOW + 1000).unwrap();
    let no = ApprovalEvent::deny(
        &p.human_id,
        NOW + 1000 - SKEW - 1,
        &ask2.request_id,
        ReasonCode::NotAuthorised,
        None,
        None,
    )
    .v2();
    assert_eq!(
        refused(record_approval(&n.dir, &signed(&p.human, &no), NOW + 1000)),
        "time_before_log"
    );
    assert!(
        record_approval(&n.dir, &consume(NOW + 1000 - SKEW), NOW + 1000).is_ok(),
        "exactly 300 s before the newest logged event is taken"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn at4_an_in_window_decision_and_consume_written_on_time_are_recorded() {
    let p = people("4");
    let n = node(&p);
    let rid = asked(&p, &n);
    assert!(record_approval(&n.dir, &approve(&p, &rid, NOW + 5), NOW + 6).is_ok());
    let used = signed(
        &p.bob,
        &ApprovalEvent::consume(&p.bob_id, NOW + 7, &rid).v2(),
    );
    assert!(record_approval(&n.dir, &used, NOW + 8).is_ok());
}

#[test]
fn at5_replay_of_a_log_written_before_the_rule_is_unchanged() {
    // a log built with the library, not the writer: a consume back-dated behind a newer event, as an old log may hold
    let p = people("5");
    let node = "0".repeat(64);
    let ask = ApprovalEvent::request_for_node(
        &node,
        &p.bob_id,
        NOW,
        ActionClass::Merge,
        H1,
        "work",
        3600,
    );
    let ask2 = ApprovalEvent::request_for_node(
        &node,
        &p.bob_id,
        NOW + 2000,
        ActionClass::Merge,
        H1,
        "work",
        3600,
    );
    let yes = ApprovalEvent::approve(&p.human_id, NOW + 1, &ask.request_id, None, None).v2();
    let used = ApprovalEvent::consume(&p.bob_id, NOW + 100, &ask.request_id).v2();
    let mut log = entropa_core::transparency_log::TransparencyLog::new();
    for (k, e) in [
        (&p.bob, &ask),
        (&p.human, &yes),
        (&p.bob, &ask2),
        (&p.bob, &used),
    ] {
        entropa_approvals::append_event(&mut log, &sign_approval(k, e).unwrap()).unwrap();
    }
    let st = entropa_approvals::replay(&log, &directory(&p), NOW + 2000);
    assert!(
        st.rejected.is_empty(),
        "replay is as before: {:?}",
        st.rejected.len()
    );
}
