//! `work approve` prints the terms it recorded. An approval signs the request id, which does not cover the request's
//! lifetime or its short label, so the command names what the ledger holds for that id. Test keys only; no network.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_approvals::{
    encode, node_id, sign, ActionClass, Actor, Directory, Event as ApprovalEvent, Role,
};
use entropa_core::Probe;
use entropa_gate::work::{configure, set_directory};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

const H1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn approve(dir: &Path, k: &Probe, e: &ApprovalEvent) -> (i32, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
        .args(["work", "approve", "--dir", dir.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let signed = encode(&sign(k, e).unwrap()).unwrap();
    c.stdin
        .take()
        .unwrap()
        .write_all(signed.as_bytes())
        .unwrap();
    let o = c.wait_with_output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    (o.status.code().unwrap_or(-1), out)
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ap1_the_request_and_its_decision_print_the_terms_the_ledger_holds() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("node");
    entropa_gate::keys::init(&dir).unwrap();
    configure(&dir, &Probe::spawn().pubkey_hex(), "work-node", &[]).unwrap();
    let bob = Probe::from_signing_key_hex(&"0b".repeat(32)).unwrap();
    let human = Probe::from_signing_key_hex(&"0c".repeat(32)).unwrap();
    let mut d = Directory::new();
    let bob_id = d.add(Actor {
        pubkey_hex: bob.pubkey_hex(),
        role: Role::Ai,
        may_approve: vec![],
        may_attest_for: vec![],
        revoked_at: None,
    });
    let human_id = d.add(Actor {
        pubkey_hex: human.pubkey_hex(),
        role: Role::Human,
        may_approve: vec![ActionClass::Merge],
        may_attest_for: vec![],
        revoked_at: None,
    });
    set_directory(&dir, &d).unwrap();
    let node = node_id(
        std::fs::read_to_string(dir.join("node.pub"))
            .unwrap()
            .trim(),
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let ask = |label: &str, secs: u64| {
        ApprovalEvent::request_for_node(&node, &bob_id, now, ActionClass::Merge, H1, label, secs)
    };
    // the approver is shown one request; another with the same id is the one recorded
    let (shown, recorded) = (ask("docs-typo", 60), ask("release-2", 604_800));
    assert_eq!(shown.request_id, recorded.request_id, "setup");
    let id = &recorded.request_id;
    let terms = format!(
        "request={id} class=merge subject={H1} ref=release-2 valid_for_secs=604800 expires={}",
        now + 604_800
    );
    let (code, out) = approve(&dir, &bob, &recorded);
    assert_eq!(code, 0);
    assert_eq!(out, format!("recorded index=0\n{terms}\n"));
    let yes = ApprovalEvent::approve(&human_id, now + 1, &shown.request_id, None, None).v2();
    let (code, out) = approve(&dir, &human, &yes);
    assert_eq!(code, 0);
    assert_eq!(out, format!("recorded index=1\n{terms}\n"));
}
