//! What a person reads when a ledger is not all right: `check` names the first record that is not one of this ledger and why,
//! `explorer` ends with 1 when its page says "not verified", `status` says that it verified nothing, and a ledger of another kind in
//! the folder is not gone on with. The lines on stdout stay as they were. Test keys only; no network.
#![cfg_attr(unix, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
#[cfg(unix)]
use entropa_core::transparency_log::encode_record;
#[cfg(unix)]
use entropa_core::Probe;
#[cfg(unix)]
use entropa_gate::work::{
    configure, outbox_pending, record_work, set_revocations, verify_work, WorkError,
};
#[cfg(unix)]
use entropa_gate::{keys, node};
#[cfg(unix)]
use entropa_ledger::{EventFields, Handle};
#[cfg(unix)]
use entropa_nodecore::{append_record_v2, append_v2, decision_fields, evidence_event};
#[cfg(unix)]
use entropa_tokens::{empty_revocations, issue_a, Claims, Tier};
#[cfg(unix)]
use std::path::{Path, PathBuf};

#[cfg(unix)]
const DECISION: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic","output":"o","run_id":"r","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;

/// `(exit code, stdout, stderr)` of the program.
#[cfg(unix)]
fn gate(args: &[&str]) -> (i32, String, String) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
        .args(args)
        .output()
        .unwrap();
    let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
    (o.status.code().unwrap(), text(&o.stdout), text(&o.stderr))
}
/// A node with three decisions.
#[cfg(unix)]
fn a_node(top: &Path) -> (PathBuf, Probe) {
    let d = top.join("node");
    keys::init(&d).unwrap();
    for _ in 0..3 {
        node::record(&d, DECISION).unwrap();
    }
    let hex = std::fs::read_to_string(d.join("platinum.key")).unwrap();
    let key = Probe::from_signing_key_hex(hex.trim()).unwrap();
    (d, key)
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn sw1_check_names_the_first_record_that_is_not_one_of_this_ledger() {
    let evidence = r#"{"kind":"evidence.change","label":"code_change","decision":"allow","reason":"within_limits","control":"hitrust_10_sdlc","total":1,"passed":1,"flagged":0,"detail":"synthetic","run_id":"r","ts":1800000009}"#;
    type Add = fn(&Path, &Probe, &str);
    let cases: [(&str, Add); 3] = [
        ("it does not decode", |d, k, _| {
            let raw = encode_record("not an event", Some("test")).unwrap();
            append_record_v2(d, "ledger", k, &raw, 1_800_000_009).unwrap();
        }),
        ("it is not a decision", |d, k, evidence| {
            let f = evidence_event(evidence, &k.pubkey_hex()).unwrap();
            append_v2(d, "ledger", k, &f).unwrap();
        }),
        ("its own signature is not of this node's key", |d, k, _| {
            // an event of another key, under this node's checkpoint
            let other = Probe::spawn();
            let f: EventFields = decision_fields(DECISION, &other.pubkey_hex()).unwrap();
            let elsewhere = d.join("elsewhere");
            append_v2(&elsewhere, "x", &other, &f).unwrap();
            let line = std::fs::read_to_string(elsewhere.join("x/records.log")).unwrap();
            let record = hex::decode(line.trim()).unwrap();
            append_record_v2(d, "ledger", k, &record, 1_800_000_009).unwrap();
        }),
    ];
    for (why, add) in cases {
        let t = tempfile::tempdir().unwrap();
        let (d, key) = a_node(t.path());
        let at = d.to_str().unwrap();
        let (code, _, err) = gate(&["check", "--dir", at]);
        assert!(code == 0 && !err.contains("record"), "control: {err}");
        add(&d, &key, evidence);
        // a right one after it: the first bad one is named
        let f = decision_fields(DECISION, &key.pubkey_hex()).unwrap();
        append_v2(&d, "ledger", &key, &f).unwrap();
        let (code, out, err) = gate(&["check", "--dir", at]);
        assert_eq!(code, 1, "{why}");
        assert_eq!(
            out,
            "verdict: signature_invalid\nrecords=5 checkpoints=5 anchors=0 format=v2\n"
        );
        let says = format!("record 3 (counted from 0): {why}");
        assert!(err.contains(&says), "{why}: {err}");
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn sw2_the_explorer_ends_with_1_when_its_page_says_not_verified() {
    let t = tempfile::tempdir().unwrap();
    let (d, _) = a_node(t.path());
    let cfg = t.path().join("config.toml");
    std::fs::write(&cfg, "org_name = \"Synthetic\"\n").unwrap();
    let run = |page: &str| {
        let out = t.path().join(page);
        let [d, c, o] = [&d, &cfg, &out].map(|p| p.to_str().unwrap());
        let r = gate(&["explorer", "--dir", d, "--config", c, "--out", o]);
        assert!(out.join("index.html").exists(), "the page is there: {r:?}");
        r
    };
    let (code, out, _) = run("sound");
    assert!(code == 0 && out.starts_with("verified: true\n"), "{out}");
    let cps = d.join("ledger/checkpoints.log");
    let text = std::fs::read_to_string(&cps).unwrap();
    let first = text.split_inclusive('\n').next().unwrap();
    std::fs::write(&cps, first).unwrap();
    let (code, out, err) = run("not");
    assert!(out.starts_with("verified: false\n"), "{out}");
    assert_eq!(code, 1, "{out}{err}");
    assert!(err.contains("not verified"), "{err}");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn sw3_status_says_that_it_verified_nothing() {
    let t = tempfile::tempdir().unwrap();
    let (d, key) = a_node(t.path());
    let (code, out, err) = gate(&["status", "--dir", d.to_str().unwrap()]);
    assert_eq!(code, 0);
    let id = entropa_approvals::key_id(&key.pubkey_hex());
    let was = format!(
        "records: 3\ncheckpoints: 3\nkey_id: {id}\npubkey: {}\n",
        key.pubkey_hex()
    );
    assert_eq!(out, was, "stdout as before");
    assert_eq!(err.lines().count(), 1, "{err}");
    assert!(
        err.contains("not verified, run `entropa-gate verify`"),
        "{err}"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn sw4_decisions_and_work_do_not_go_on_with_each_others_records() {
    const NOW: u64 = 1_800_000_000;
    const SAYS: &str = "is not a record of this ledger";
    let t = tempfile::tempdir().unwrap();
    let (d, _) = a_node(t.path());
    let issuer = Probe::spawn();
    configure(
        &d,
        &issuer.pubkey_hex(),
        "aud",
        &[("bob", Handle::BuilderAgent)],
    )
    .unwrap();
    set_revocations(&d, &empty_revocations(&issuer, NOW)).unwrap();
    let claims = Claims {
        token_id: format!("{:032x}", 2),
        subject: "bob".into(),
        tier: Tier::T1,
        corpora: vec![],
        actions: vec!["record:finding".into()],
        spend_cap: 0,
        rate_cap: 120,
        not_before: NOW - 60,
        expiry: NOW + 86_400,
        audience: "aud".into(),
        parent: None,
    };
    let bob = issue_a(&issuer, &claims).unwrap();
    let work = |i: usize| {
        let e = format!(r#"{{"event":"finding","finding_id":"f-{i}","severity":"low"}}"#);
        record_work(&d, &bob, &e, NOW)
    };
    for i in 0..3 {
        work(i).unwrap();
    }
    let read = |sub: &str| {
        ["records.log", "checkpoints.log"].map(|f| std::fs::read(d.join(sub).join(f)).unwrap())
    };
    let put = |sub: &str, what: &[Vec<u8>; 2]| {
        for (f, bytes) in ["records.log", "checkpoints.log"].iter().zip(what) {
            std::fs::write(d.join(sub).join(f), bytes).unwrap();
        }
    };
    let (decisions, events) = (read("ledger"), read("work"));
    put("ledger", &events);
    put("work", &decisions);
    let e = format!("{:?}", node::record(&d, DECISION).unwrap_err());
    assert!(e.contains(SAYS), "{e}");
    match work(3) {
        Err(WorkError::Io(m)) => assert!(m.contains(SAYS), "{m}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(outbox_pending(&d), 0);
    assert_eq!(
        (read("ledger"), read("work")),
        (events.clone(), decisions.clone())
    );
    // each in its own folder again: both go on
    put("ledger", &decisions);
    put("work", &events);
    node::record(&d, DECISION).unwrap();
    work(3).unwrap();
    assert_eq!(node::verify(&d).unwrap(), "OK records=4 checkpoints=4");
    assert!(verify_work(&d).unwrap().starts_with("OK records=4 "));
}
