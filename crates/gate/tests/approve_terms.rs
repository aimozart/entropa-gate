//! `work approve` prints the terms it recorded, as the ledger holds them. The request id covers them all, the lifetime and the short label
//! too, so an approval of the terms somebody was shown is none of other terms. Test keys only; no network.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod utc;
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
        ApprovalEvent::request_v3(&node, &bob_id, now, ActionClass::Merge, H1, label, secs)
    };
    // the approver is shown one request; another, of other terms, is the one recorded
    let (shown, recorded) = (ask("docs-typo", 60), ask("release-2", 604_800));
    assert_ne!(shown.request_id, recorded.request_id);
    let id = &recorded.request_id;
    let terms = format!(
        "request={id} class=merge subject={H1} ref=release-2 valid_for_secs=604800 expires={}\n\
         asked by {bob_id} (ai) for node {node}, usable for 7 days, until {}",
        now + 604_800,
        utc::utc(now + 604_800)
    );
    let (code, out) = approve(&dir, &bob, &recorded);
    assert_eq!(code, 0);
    assert_eq!(out, format!("recorded index=0\n{terms}\n"));
    let yes = |ask| ApprovalEvent::approve_request(ask, &human_id, now + 1, None, None).unwrap();
    let (code, out) = approve(&dir, &human, &yes(&shown));
    assert_eq!(
        (code, out.as_str()),
        (1, ""),
        "an approval of what was shown"
    );
    let (code, out) = approve(&dir, &human, &yes(&recorded));
    assert_eq!(code, 0);
    assert_eq!(out, format!("recorded index=1\n{terms}\n"));
}
