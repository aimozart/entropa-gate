//! An approval is for one node: a request names the node it is for (from version 2 of the approval events on), and a node
//! records only requests for itself.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod in_version_3;
use entropa_approvals::{
    check, encode as encode_approval, node_id, sign as sign_approval, ActionClass, Actor,
    AttestationPolicy, BlockReason, Directory, Event as ApprovalEvent, GateDecision, Role,
};
use entropa_core::Probe;
use entropa_gate::work::{
    approvals_state, configure, read_approvals, record_approval, set_directory, WorkError,
};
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
fn refused(r: Result<u64, WorkError>) -> &'static str {
    match r {
        Err(WorkError::Refused(c)) => c,
        other => panic!("not a refusal: {other:?}"),
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn an1_a_request_and_approval_copied_to_another_node_are_refused_there_and_nothing_is_recorded() {
    let p = people("1");
    let a = node(&p);
    let (ask, yes, _) = pair(&p, &id_of(&a.dir));
    record_approval(&a.dir, &ask, NOW).unwrap();
    record_approval(&a.dir, &yes, NOW + 1).unwrap();
    // node B: the same directory, its own key
    let b = node(&p);
    assert_eq!(
        refused(record_approval(&b.dir, &ask, NOW + 2)),
        "wrong_node"
    );
    assert!(record_approval(&b.dir, &yes, NOW + 2).is_err());
    assert!(
        read_approvals(&b.dir).unwrap().is_empty(),
        "node B recorded a copied event"
    );
    assert!(matches!(
        merge_allowed(&b.dir, NOW + 3),
        GateDecision::Blocked(_)
    ));
    // node C: a different directory and its own key
    let other = people("2");
    let c = node(&other);
    assert_eq!(
        refused(record_approval(&c.dir, &ask, NOW + 2)),
        "wrong_node"
    );
    assert!(
        read_approvals(&c.dir).unwrap().is_empty(),
        "node C recorded a copied event"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn an1b_a_request_whose_node_is_uppercase_hex_or_63_characters_is_refused_as_malformed() {
    let p = people("1");
    let a = node(&p);
    let id = id_of(&a.dir);
    let (ask, _, _) = pair(&p, &id);
    for bad in [
        ask.replace(&id, &id.to_uppercase()),
        ask.replace(&id, &id[..63]),
    ] {
        assert_eq!(refused(record_approval(&a.dir, &bad, NOW)), "bad_event");
    }
    assert!(read_approvals(&a.dir).unwrap().is_empty());
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn an2_a_request_and_approval_for_this_node_are_recorded_and_allow_the_action() {
    let p = people("1");
    let a = node(&p);
    let (ask, yes, _) = pair(&p, &id_of(&a.dir));
    assert_eq!(record_approval(&a.dir, &ask, NOW), Ok(0));
    assert_eq!(record_approval(&a.dir, &yes, NOW + 1), Ok(1));
    assert!(matches!(
        merge_allowed(&a.dir, NOW + 2),
        GateDecision::Allowed { .. }
    ));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn an3_an_approval_used_on_one_node_is_used_there_only() {
    let p = people("1");
    let (a, b) = (node(&p), node(&p));
    for n in [&a, &b] {
        let (ask, yes, _) = pair(&p, &id_of(&n.dir));
        record_approval(&n.dir, &ask, NOW).unwrap();
        record_approval(&n.dir, &yes, NOW + 1).unwrap();
    }
    let rid = pair(&p, &id_of(&a.dir)).2;
    let used = ApprovalEvent::consume(&p.bob_id, NOW + 2, &rid).v3();
    record_approval(&a.dir, &signed(&p.bob, &used), NOW + 2).unwrap();
    assert!(matches!(
        merge_allowed(&a.dir, NOW + 3),
        GateDecision::Blocked(BlockReason::AlreadyUsed)
    ));
    assert!(matches!(
        merge_allowed(&b.dir, NOW + 3),
        GateDecision::Allowed { .. }
    ));
    // A's consume copied to B is refused there: its request is not B's
    assert!(record_approval(&b.dir, &signed(&p.bob, &used), NOW + 3).is_err());
    assert!(matches!(
        merge_allowed(&b.dir, NOW + 4),
        GateDecision::Allowed { .. }
    ));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn an4_a_version_1_request_or_approval_is_refused_at_the_node_and_nothing_is_recorded() {
    let p = people("1");
    let a = node(&p);
    let ask = ApprovalEvent::request(&p.bob_id, NOW, ActionClass::Merge, H1, "work", 3600);
    assert_eq!(
        refused(record_approval(&a.dir, &signed(&p.bob, &ask), NOW)),
        "unsupported_version"
    );
    let yes = ApprovalEvent::approve(&p.human_id, NOW + 1, &ask.request_id, None, None);
    assert_eq!(
        refused(record_approval(&a.dir, &signed(&p.human, &yes), NOW + 1)),
        "unsupported_version"
    );
    assert!(read_approvals(&a.dir).unwrap().is_empty());
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn an5_the_node_id_command_prints_the_id_a_request_must_name() {
    let p = people("1");
    let a = node(&p);
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
        .args(["work", "node-id", "--dir", a.dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), id_of(&a.dir));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn an6_the_approvals_ledger_takes_no_event_under_a_checkpoint_of_another_key() {
    let p = people("1");
    let n = node(&p);
    let (ask, yes, _) = pair(&p, &id_of(&n.dir));
    record_approval(&n.dir, &ask, NOW).unwrap();
    let l = n.dir.join("approvals");
    let records = std::fs::read_to_string(l.join("records.log")).unwrap();
    let mut log = entropa_core::transparency_log::TransparencyLog::new();
    for r in records.lines() {
        log.append(&hex::decode(r).unwrap());
    }
    let line = serde_json::to_string(&log.checkpoint(&Probe::spawn(), NOW)).unwrap();
    std::fs::write(l.join("checkpoints.log"), format!("{line}\n")).unwrap();
    assert!(record_approval(&n.dir, &yes, NOW + 1).is_err());
    assert_eq!(
        std::fs::read_to_string(l.join("records.log")).unwrap(),
        records
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn an7_an_approvals_folder_with_a_record_that_is_no_approval_takes_no_event() {
    const REQUEST: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic","output":"o","run_id":"r","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;
    let p = people("7");
    let n = node(&p);
    let (ask, yes, _) = pair(&p, &id_of(&n.dir));
    entropa_gate::node::record(&n.dir, REQUEST).unwrap();
    // a restore put the decisions there: right signatures of the same key
    let at = n.dir.join("approvals");
    std::fs::create_dir(&at).unwrap();
    for f in ["records.log", "checkpoints.log"] {
        std::fs::copy(n.dir.join("ledger").join(f), at.join(f)).unwrap();
    }
    let files = || ["records.log", "checkpoints.log"].map(|f| std::fs::read(at.join(f)).unwrap());
    let before = files();
    for event in [&ask, &yes] {
        let e = format!("{:?}", record_approval(&n.dir, event, NOW).unwrap_err());
        assert!(e.contains("record 0 is not an approval event"), "{e}");
        assert_eq!(files(), before);
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn an8_a_record_that_is_no_approval_closes_every_door_of_the_approvals_ledger() {
    use entropa_core::transparency_log::encode_record;
    let p = people("8");
    for what in [
        "another ledger's record",
        "an approval event under another label",
        "an approval under the label of a denial",
    ] {
        let n = node(&p);
        let (ask, yes, _) = pair(&p, &id_of(&n.dir));
        record_approval(&n.dir, &ask, NOW).unwrap();
        record_approval(&n.dir, &yes, NOW + 1).unwrap();
        assert!(
            matches!(merge_allowed(&n.dir, NOW + 2), GateDecision::Allowed { .. }),
            "control"
        );
        let record = match what {
            "another ledger's record" => encode_record("{}", Some("platinum.decision")),
            "an approval under the label of a denial" => encode_record(&yes, Some("approval.deny")),
            _ => encode_record(&yes, Some("work.event")),
        }
        .unwrap();
        // the holder of the key put it there: the checkpoint over it is right
        let seed = std::fs::read_to_string(n.dir.join("platinum.key")).unwrap();
        let key = Probe::from_signing_key_hex(seed.trim()).unwrap();
        entropa_nodecore::append_record_v2(&n.dir, "approvals", &key, &record, NOW + 2).unwrap();
        let says = "record 2 is not an approval event";
        let state = approvals_state(&n.dir, NOW + 3).map(|_| "a state");
        let read = read_approvals(&n.dir).map(|_| "events");
        let terms = entropa_gate::work::approval_terms(&n.dir, 0).map(|_| "terms");
        for (door, r) in [("state", state), ("read", read), ("terms", terms)] {
            let e = r.expect_err(&format!("{what}, {door}")).to_string();
            assert!(e.contains(says), "{what}, {door}: {e}");
        }
        let e = format!("{:?}", record_approval(&n.dir, &yes, NOW + 3).unwrap_err());
        assert!(e.contains(says), "{what}, record: {e}");
        // a change of the directory goes on, and says that nobody knows which revocation is in force
        let mut d = directory(&p);
        d.revoke(&p.bob_id, 1);
        let file = n._t.path().join("directory.json");
        set_directory(&n.dir, &d).unwrap();
        std::fs::copy(n.dir.join("approvals-directory.json"), &file).unwrap();
        let said = entropa_gate::work::set_directory_file(&n.dir, &file)
            .unwrap()
            .join("\n");
        assert!(said.contains(says), "{what}, directory: {said}");
    }
}
