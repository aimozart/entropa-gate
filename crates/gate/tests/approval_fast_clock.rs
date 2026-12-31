//! One actor's future-dated event must not block every other actor. The writer takes an event dated up to the clock-skew
//! allowance (300 s) after the node's clock, and refuses an event dated more than that allowance before the newest event
//! recorded. So an event dated now + 300 by one actor puts the log's bar at now, and every other actor's event dated even
//! a few seconds before now is refused until the clock catches up. An honest event dated 10 s before the node's clock,
//! inside the allowance, must be recorded whatever another actor dated theirs.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod in_version_3;
use entropa_approvals::{
    encode as encode_approval, node_id, sign as sign_approval, ActionClass, Actor, Directory,
    Event as ApprovalEvent, ReasonCode, Role,
};
use entropa_core::Probe;
use entropa_gate::work::{configure, record_approval, set_directory};
use in_version_3::InVersion3;
use std::path::{Path, PathBuf};

const NOW: u64 = 1_800_000_000;
const H1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const H2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn key(c: char) -> Probe {
    Probe::from_signing_key_hex(&c.to_string().repeat(64)).unwrap()
}
fn id(k: &Probe) -> String {
    entropa_approvals::key_id(&k.pubkey_hex())
}
fn actor(k: &Probe, role: Role, approves: bool) -> Actor {
    Actor {
        pubkey_hex: k.pubkey_hex(),
        role,
        may_approve: if approves {
            vec![ActionClass::Merge]
        } else {
            vec![]
        },
        may_attest_for: vec![],
        revoked_at: None,
    }
}
fn signed(k: &Probe, e: &ApprovalEvent) -> String {
    encode_approval(&sign_approval(k, e).unwrap()).unwrap()
}
fn id_of(dir: &Path) -> String {
    node_id(
        std::fs::read_to_string(dir.join("node.pub"))
            .unwrap()
            .trim(),
    )
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn fc1_an_event_dated_ahead_by_one_actor_does_not_block_an_in_window_event_of_another() {
    let (bob, carol, dana) = (key('b'), key('c'), key('d'));
    let t = tempfile::tempdir().unwrap();
    let dir: PathBuf = t.path().join("node");
    entropa_gate::keys::init(&dir).unwrap();
    configure(&dir, &Probe::spawn().pubkey_hex(), "work-node", &[]).unwrap();
    let mut d = Directory::new();
    d.add(actor(&bob, Role::Ai, false));
    d.add(actor(&carol, Role::Human, true));
    d.add(actor(&dana, Role::Human, true));
    set_directory(&dir, &d).unwrap();
    // bob asks twice, dated a minute before NOW
    let ask = |h: &str| {
        let a = ApprovalEvent::request_v3(
            &id_of(&dir),
            &id(&bob),
            NOW - 60,
            ActionClass::Merge,
            h,
            "work",
            3600,
        );
        record_approval(&dir, &signed(&bob, &a), NOW).unwrap();
        a.request_id
    };
    let (r1, r2) = (ask(H1), ask(H2));
    // carol decides the first, dated as far ahead as the writer allows
    let ahead = ApprovalEvent::approve(&id(&carol), NOW + 300, &r1, None, None).v3();
    record_approval(&dir, &signed(&carol, &ahead), NOW).unwrap();
    // dana denies the second, dated 10 s before the node's clock: inside the allowance
    let no = ApprovalEvent::deny(
        &id(&dana),
        NOW - 10,
        &r2,
        ReasonCode::NotAuthorised,
        None,
        None,
    )
    .v3();
    let r = record_approval(&dir, &signed(&dana, &no), NOW);
    assert!(
        r.is_ok(),
        "another actor's future-dated event blocked an in-window event: {r:?}"
    );
}
