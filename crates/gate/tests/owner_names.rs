//! `entropa-gate names` and `entropa-gate word`: the key holder's own names and words, set on purpose and for ever, and the records
//! that follow. Everything runs through the program. Test keys only; no network.
// off Unix every test here is left out, and what they share with it
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod in_version_3;
use entropa_approvals::{encode, sign, ActionClass, Actor, Directory, Event, Role};
use entropa_core::transparency_log::{decode_record, encode_record};
use entropa_core::Probe;
use entropa_gate::work::{
    configure, outbox_pending, read_approvals, set_directory, set_revocations,
};
use entropa_ledger::{Handle, LedgerStore};
use entropa_tokens::{empty_revocations, issue_a, Claims, Tier};
use in_version_3::InVersion3;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const REQUEST: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic","output":"o","run_id":"r","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;
const NAMES: [&str; 5] = ["--tenant", "acme", "--no-handle", "--synthetic", "no"];

/// `(exit code, stdout, stderr)` of the program in the node `d`: `args` before `--dir`, `more` after it.
fn run(d: &Path, args: &[&str], more: &[&str], stdin: &str) -> (i32, String, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
        .args(args)
        .args(["--dir", d.to_str().unwrap()])
        .args(more)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // a command that reads nothing may be gone already
    let _ = c.stdin.take().unwrap().write_all(stdin.as_bytes());
    let o = c.wait_with_output().unwrap();
    let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
    (o.status.code().unwrap(), text(o.stdout), text(o.stderr))
}
fn names(d: &Path, more: &[&str]) -> (i32, String, String) {
    run(d, &["names"], more, "")
}
fn word(d: &Path, more: &[&str]) -> (i32, String, String) {
    run(d, &["word"], more, "")
}
fn record(d: &Path, request: &str) -> (i32, String, String) {
    run(d, &["record"], &[], request)
}
fn verify(d: &Path) -> (i32, String, String) {
    run(d, &["verify"], &[], "")
}
fn a_node(top: &Path) -> PathBuf {
    let d = top.join("node");
    assert_eq!(run(&d, &["init"], &[], "").0, 0);
    d
}
/// `NAMES` for good.
fn switch(d: &Path) {
    let (code, _, err) = names(d, &[&NAMES[..], &["--auditors-read-v2"]].concat());
    assert_eq!(code, 0, "{err}");
}
/// Every file under `d` with its bytes.
fn all(d: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(d).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            v.push((p.clone(), Vec::new()));
            v.extend(all(&p));
        } else {
            v.push((p.clone(), std::fs::read(&p).unwrap()));
        }
    }
    v.sort();
    v
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
/// A node with a work ledger's trust: `bob` writes as `writer`. The token file and the node.
fn a_work_node(top: &Path, writer: Handle) -> (PathBuf, PathBuf, Probe) {
    let d = a_node(top);
    let issuer = Probe::spawn();
    configure(&d, &issuer.pubkey_hex(), "synthetic", &[("bob", writer)]).unwrap();
    set_revocations(&d, &empty_revocations(&issuer, now())).unwrap();
    let claims = Claims {
        token_id: format!("{:032x}", 2),
        subject: "bob".into(),
        tier: Tier::T1,
        corpora: vec![],
        actions: vec!["record:finding".into()],
        spend_cap: 0,
        rate_cap: 120,
        not_before: now() - 60,
        expiry: now() + 86_400,
        audience: "synthetic".into(),
        parent: None,
    };
    let token = top.join("token");
    std::fs::write(&token, issue_a(&issuer, &claims).unwrap()).unwrap();
    std::fs::write(top.join("issuer.pub"), issuer.pubkey_hex()).unwrap();
    (d, token, issuer)
}
fn finding(d: &Path, token: &Path, i: u32) -> (i32, String, String) {
    let request = format!(r#"{{"event":"finding","finding_id":"f-{i}","severity":"low"}}"#);
    let token = token.to_str().unwrap();
    run(d, &["work", "record"], &["--token", token], &request)
}
/// `bob` writes as `writer` from now on, by the command.
fn writes_as(top: &Path, d: &Path, writer: &str) -> (i32, String, String) {
    let (issuer, subject) = (top.join("issuer.pub"), format!("bob={writer}"));
    let more = [
        "--issuer",
        issuer.to_str().unwrap(),
        "--audience",
        "synthetic",
    ];
    let more = [&more[..], &["--subject", &subject, "--replace"]].concat();
    run(d, &["work", "configure"], &more, "")
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn n1_without_the_last_word_the_command_shows_and_writes_nothing() {
    let t = tempfile::tempdir().unwrap();
    let d = a_node(t.path());
    assert_eq!(record(&d, REQUEST).0, 0);
    let before = all(&d);
    let text = ["--tenant-text", "Acme Loans"];
    let (code, out, err) = names(&d, &[&NAMES[..], &text].concat());
    assert_eq!(code, 2, "{err}");
    for part in [
        r#""tenant":"acme""#,
        r#""tenant_text":"Acme Loans""#,
        r#""synthetic":false"#,
        "cannot be undone",
        "does not know the command `names`",
        "not checked",
    ] {
        assert!(out.contains(part), "{part}: {out}");
    }
    assert!(err.contains("nothing was written") && err.contains("--auditors-read-v2"));
    assert_eq!(all(&d), before);
    switch(&d);
    let before = all(&d);
    let w = ["--list", "label", "--word", "x-loan-review"];
    let (code, out, err) = word(&d, &w);
    assert_eq!(code, 2, "{err}");
    assert!(out.contains("word 1 of 64"), "{out}");
    assert!(out.contains("cannot be taken back") && out.contains("published"));
    assert!(err.contains("nothing was written") && err.contains("--forever"));
    // names over names: the old and the new beside each other
    let (code, out, _) = names(
        &d,
        &["--tenant", "beta", "--no-handle", "--synthetic", "yes"],
    );
    assert_eq!(code, 2);
    assert!(out.contains("acme") && out.contains("beta"), "{out}");
    assert_eq!(all(&d), before);
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn n2_the_owner_names_the_ledger_and_writes_in_his_own_words() {
    let t = tempfile::tempdir().unwrap();
    let d = a_node(t.path());
    assert_eq!(record(&d, REQUEST).0, 0);
    let own = REQUEST.replace("nl_query", "x-loan-review");
    let text = [
        "--list",
        "label",
        "--word",
        "x-loan-review",
        "--text",
        "A person reads the loan file",
        "--forever",
    ];
    let (code, _, err) = word(&d, &text);
    assert_eq!(code, 1);
    assert!(err.contains("entropa-gate names"), "{err}");
    switch(&d);
    // the new version, the words of before, and a word nobody defined
    assert_eq!(record(&d, REQUEST).0, 0);
    let before = all(&d);
    let (code, out, err) = record(&d, &own);
    assert_eq!((code, out.as_str()), (1, ""));
    assert!(
        err.contains("label") && err.contains("entropa-gate word"),
        "{err}"
    );
    assert!(
        !err.contains("loan"),
        "a refusal never echoes the request: {err}"
    );
    assert_eq!(all(&d), before);
    let (code, out, err) = word(&d, &text);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("record 3"), "{out}");
    let (code, out, err) = record(&d, &own);
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with(r#"{"index":4,"#), "{out}");
    assert!(err.is_empty(), "{err}");
    let (code, out, err) = verify(&d);
    assert_eq!((code, err.as_str()), (0, ""));
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 3, "{out}");
    assert_eq!(lines[0], "OK records=5 checkpoints=5");
    assert!(lines[1].contains("acme") && lines[1].contains("not checked"));
    assert_eq!(lines[2], "Unpinned (no key given)");
    let (code, out, _) = run(&d, &["status"], &[], "");
    assert_eq!(code, 0);
    assert!(
        out.contains("acme") && out.contains("label 1 of 64"),
        "{out}"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn n3_a_request_names_nobody() {
    let t = tempfile::tempdir().unwrap();
    let d = a_node(t.path());
    switch(&d);
    let before = all(&d);
    for field in ["tenant", "handle", "text", "tenant_text"] {
        let named = REQUEST.replacen('{', &format!("{{\"{field}\":\"acme\","), 1);
        let (code, _, err) = record(&d, &named);
        assert_eq!((code, err.trim()), (1, "invalid: unknown field"), "{field}");
    }
    assert_eq!(all(&d), before);
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn n4_half_said_is_not_said() {
    let t = tempfile::tempdir().unwrap();
    let d = a_node(t.path());
    let before = all(&d);
    let last = "--auditors-read-v2";
    for more in [
        &["--tenant", "acme", "--no-handle", last][..],
        &["--tenant", "acme", "--synthetic", "no", last],
        &["--no-handle", "--synthetic", "no", last],
        &[
            "--tenant",
            "a",
            "--no-tenant",
            "--no-handle",
            "--synthetic",
            "no",
            last,
        ],
        &["--tenant", "a", "--no-handle", "--synthetic", "maybe", last],
        &[
            "--no-tenant",
            "--tenant-text",
            "T",
            "--no-handle",
            "--synthetic",
            "no",
            last,
        ],
        &[
            "--ledger",
            "evidence",
            "--no-tenant",
            "--no-handle",
            "--synthetic",
            "no",
            last,
        ],
        &[
            "--no-tenant",
            "--no-handle",
            "--synthetic",
            "no",
            last,
            last,
        ],
        &[
            "--no-tenant",
            "--no-handle",
            "--synthetic",
            "no",
            "--forever",
        ],
    ] {
        let (code, out, err) = names(&d, more);
        assert_eq!((code, out.as_str()), (2, ""), "{more:?}");
        assert!(err.starts_with("usage: "), "{more:?}: {err}");
    }
    // a name nobody may take is refused, not a usage error
    for name in ["Acme", "x-acme", "verified", "a--b", ""] {
        let (code, _, err) = names(
            &d,
            &["--tenant", name, "--no-handle", "--synthetic", "no", last],
        );
        assert_eq!(code, 1, "{name}");
        assert!(err.contains("tenant"), "{name}: {err}");
    }
    assert_eq!(all(&d), before);
    switch(&d);
    let before = all(&d);
    for more in [
        &["--word", "x-a", "--forever"][..],
        &["--list", "label", "--forever"],
        &["--list", "colour", "--word", "x-a", "--forever"],
    ] {
        let (code, _, err) = word(&d, more);
        assert_eq!(code, 2, "{more:?}");
        assert!(err.starts_with("usage: "), "{more:?}: {err}");
    }
    for more in [
        &["--list", "label", "--word", "a", "--forever"][..],
        &["--list", "actor", "--word", "x-a", "--forever"],
        &[
            "--list",
            "label",
            "--word",
            "x-a",
            "--text",
            "me@example.org",
            "--forever",
        ],
    ] {
        assert_eq!(word(&d, more).0, 1, "{more:?}");
    }
    assert_eq!(all(&d), before);
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn n5_a_ledger_that_does_not_verify_is_not_named() {
    let t = tempfile::tempdir().unwrap();
    let d = a_node(t.path());
    assert_eq!(record(&d, REQUEST).0, 0);
    // a record nobody signed, under a sound checkpoint
    let hex = std::fs::read_to_string(d.join("platinum.key")).unwrap();
    let k = Probe::from_signing_key_hex(hex.trim()).unwrap();
    let store = entropa_ledger::FileStore::open_read_only(&d.join("ledger")).unwrap();
    let rec = entropa_ledger::LedgerStore::record(&store, 0).unwrap();
    let (mut other, label) = decode_record(&rec).unwrap();
    let at = other.find(r#""sig":""#).unwrap() + 7;
    let flipped = if &other[at..=at] == "0" { "1" } else { "0" };
    other.replace_range(at..=at, flipped);
    let other = encode_record(&other, label.as_deref()).unwrap();
    entropa_nodecore::append_record_v2(&d, "ledger", &k, &other, now()).unwrap();
    assert_eq!(verify(&d).0, 1, "control");
    let before = all(&d);
    for last in [&[][..], &["--auditors-read-v2"]] {
        let (code, _, err) = names(&d, &[&NAMES[..], last].concat());
        assert_eq!(code, 1);
        assert!(err.contains("record 1"), "{err}");
    }
    assert_eq!(all(&d), before);
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn n6_init_can_name_the_ledger_from_its_first_record() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path().join("node");
    for more in [
        &["--tenant", "acme"][..],
        &["--synthetic", "no"],
        &["--tenant", "acme", "--no-handle"],
    ] {
        assert_eq!(run(&d, &["init"], more, "").0, 2, "{more:?}");
    }
    let bad = ["--tenant", "Acme", "--no-handle", "--synthetic", "no"];
    assert_eq!(run(&d, &["init"], &bad, "").0, 1);
    assert!(!d.exists(), "no key is made for a name nobody may take");
    let (code, out, err) = run(&d, &["init"], &NAMES, "");
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("initialised\n"), "{out}");
    assert_eq!(record(&d, REQUEST).0, 0);
    let (code, out, _) = verify(&d);
    assert_eq!(code, 0);
    assert!(out.starts_with("OK records=2 checkpoints=2\n"), "{out}");
    assert!(out.contains("acme"));
    // without names nothing is different from before
    let d = a_node(&t.path().join("plain"));
    assert!(!d.join("ledger/ledger.id").exists());
    assert!(!d.join("ledger/records.log").exists());
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn n7_a_version_1_node_says_so_beside_what_it_always_said() {
    let t = tempfile::tempdir().unwrap();
    let d = a_node(t.path());
    let (code, out, err) = record(&d, REQUEST);
    assert_eq!((code, out.lines().count()), (0, 1));
    assert!(err.contains("version 1"), "{err}");
    let (code, out, err) = verify(&d);
    assert_eq!(code, 0);
    assert_eq!(out, "OK records=1 checkpoints=1\nUnpinned (no key given)\n");
    assert!(err.contains("version 1"), "{err}");
    let (code, out, err) = run(&d, &["status"], &[], "");
    assert_eq!((code, out.lines().count()), (0, 4), "{out}");
    assert!(
        err.contains("version 1") && err.contains("counted only"),
        "{err}"
    );
    switch(&d);
    for args in ["verify", "status"] {
        let (code, _, err) = run(&d, &[args], &[], "");
        assert_eq!(code, 0);
        assert!(!err.contains("version 1"), "{args}: {err}");
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn n8_the_header_without_a_version_2_record_has_two_causes() {
    let t = tempfile::tempdir().unwrap();
    let d = a_node(t.path());
    assert_eq!(record(&d, REQUEST).0, 0);
    let header = r#"{"format":4,"records":2}"#;
    std::fs::write(d.join("ledger/ledger.id"), header).unwrap();
    let both = |s: &str| s.contains("stopped") && s.contains("cut back") && s.contains("anchor");
    let before = all(&d);
    let (code, _, err) = record(&d, REQUEST);
    assert_eq!(code, 1);
    assert!(both(&err), "{err}");
    let (code, out, _) = names(&d, &NAMES);
    assert_eq!(code, 2);
    assert!(both(&out) && out.contains("1 record"), "{out}");
    assert_eq!(all(&d), before);
    switch(&d);
    assert!(verify(&d).1.starts_with("OK records=2 checkpoints=2\n"));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn n9_a_backup_of_a_named_ledger_is_restored_and_written_on() {
    let t = tempfile::tempdir().unwrap();
    let d = a_node(t.path());
    switch(&d);
    assert_eq!(record(&d, REQUEST).0, 0);
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/node-backup.sh");
    let sh = |args: &[&str]| {
        let o = Command::new("sh")
            .arg(script)
            .args(args)
            .env("GATE", env!("CARGO_BIN_EXE_entropa-gate"))
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    };
    let (archive, back) = (t.path().join("a.tar"), t.path().join("back"));
    let [d, a, b] = [&d, &archive, &back].map(|p| p.to_str().unwrap());
    let said = sh(&["backup", d, a]);
    let sum = said
        .lines()
        .find_map(|l| l.strip_prefix("sha256: "))
        .unwrap();
    sh(&["restore", a, b, "--sha256", sum]);
    let restored = back.join("node");
    assert_eq!(record(&restored, REQUEST).0, 0);
    let (code, out, _) = verify(&restored);
    assert_eq!(code, 0);
    assert!(out.starts_with("OK records=3 checkpoints=3\n"), "{out}");
    assert!(restored.join("ledger/.lock").is_dir());
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn n10_what_is_so_already_is_not_written_again() {
    let t = tempfile::tempdir().unwrap();
    let d = a_node(t.path());
    switch(&d);
    let w = [
        "--list",
        "label",
        "--word",
        "x-a",
        "--text",
        "One text",
        "--forever",
    ];
    assert_eq!(word(&d, &w).0, 0);
    let before = all(&d);
    // a start script gives both commands every day
    for _ in 0..10 {
        let again = names(&d, &[&NAMES[..], &["--auditors-read-v2"]].concat());
        for (code, out, err) in [again, word(&d, &w), names(&d, &NAMES), word(&d, &w[..6])] {
            assert_eq!((code, err.as_str()), (0, ""), "{out}");
            assert!(out.contains("nothing to write"), "{out}");
        }
    }
    assert_eq!(all(&d), before);
    // another text is a change, and so is the first one after it
    for text in ["Another text", "One text"] {
        let w = [
            "--list",
            "label",
            "--word",
            "x-a",
            "--text",
            text,
            "--forever",
        ];
        assert!(word(&d, &w).1.starts_with("word defined"));
    }
    assert!(verify(&d).1.starts_with("OK records=4 "));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn n11_a_program_that_goes_on_writes_the_names_another_one_changed() {
    let t = tempfile::tempdir().unwrap();
    let d = a_node(t.path());
    let write = || entropa_gate::node::record(&d, REQUEST).unwrap();
    // before the change, over it, and over the next one: always this process
    write();
    write();
    switch(&d);
    write();
    let more = [
        "--tenant",
        "beta",
        "--no-handle",
        "--synthetic",
        "yes",
        "--auditors-read-v2",
    ];
    assert_eq!(names(&d, &more).0, 0);
    write();
    let (code, out, _) = verify(&d);
    assert_eq!(code, 0);
    assert!(out.starts_with("OK records=6 checkpoints=6\n"), "{out}");
    assert!(out.contains("beta"), "{out}");
}

const WORK: [&str; 2] = ["--ledger", "work"];

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn k1_a_work_ledger_is_named_and_its_writers_get_own_words() {
    let t = tempfile::tempdir().unwrap();
    let (d, token, _) = a_work_node(t.path(), Handle::BuilderAgent);
    assert_eq!(finding(&d, &token, 0).0, 0);
    let last = ["--auditors-read-v2"];
    let (code, _, err) = names(&d, &[&WORK[..], &NAMES, &last].concat());
    assert_eq!(code, 0, "{err}");
    assert!(
        !d.join("ledger/ledger.id").exists(),
        "the other ledger is as it was"
    );
    assert_eq!(finding(&d, &token, 1).0, 0);
    // a writer's word the ledger does not know: refused where it is set
    let undefined = |(code, out, err): (i32, String, String)| {
        assert_eq!((code, out.as_str()), (1, ""), "{err}");
        assert!(err.contains("entropa-gate word"), "{err}");
    };
    let trust = std::fs::read_to_string(d.join("work-trust.json")).unwrap();
    undefined(writes_as(t.path(), &d, "x-night-bot"));
    assert_eq!(
        std::fs::read_to_string(d.join("work-trust.json")).unwrap(),
        trust
    );
    // and where it stands in the trust file already; nothing waits then
    let own = trust.replace("builder-agent", "x-night-bot");
    std::fs::write(d.join("work-trust.json"), own).unwrap();
    undefined(finding(&d, &token, 2));
    assert_eq!(outbox_pending(&d), 0);
    let actor = ["--list", "actor", "--word", "x-night-bot", "--forever"];
    let (code, _, err) = word(&d, &[&WORK[..], &actor].concat());
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = writes_as(t.path(), &d, "x-night-bot");
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = finding(&d, &token, 2);
    assert_eq!(code, 0, "{err}");
    let (code, out, _) = run(&d, &["work", "verify"], &[], "");
    assert_eq!(code, 0);
    assert!(out.starts_with("OK records=5 checkpoints=5 root="), "{out}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 3, "{out}");
    assert!(lines[1].contains("acme") && lines[1].contains("not checked"));
    let events = entropa_gate::work::work_events(&d).unwrap();
    let writers: Vec<&str> = events.iter().map(|(w, _)| w.as_str()).collect();
    assert_eq!(writers, ["builder-agent", "builder-agent", "x-night-bot"]);
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn k2_an_own_word_in_a_version_1_ledger_is_refused_and_nothing_waits() {
    let t = tempfile::tempdir().unwrap();
    let (d, token, _) = a_work_node(t.path(), Handle::BuilderAgent);
    let (code, _, err) = writes_as(t.path(), &d, "x-night-bot");
    assert_eq!(code, 1);
    assert!(err.contains("entropa-gate names"), "{err}");
    let trust = std::fs::read_to_string(d.join("work-trust.json")).unwrap();
    let own = trust.replace("builder-agent", "x-night-bot");
    std::fs::write(d.join("work-trust.json"), own).unwrap();
    let (code, _, err) = finding(&d, &token, 0);
    assert_eq!(code, 1);
    assert!(err.contains("entropa-gate names"), "{err}");
    assert_eq!(outbox_pending(&d), 0);
    // a word that is no handle and has not the form of an own word: as before
    let (code, _, err) = writes_as(t.path(), &d, "night-bot");
    assert_eq!((code, err.trim()), (1, "subject: unknown handle"));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn k3_waiting_events_stop_the_first_switch_only_and_get_the_names_in_force_at_their_replay() {
    let t = tempfile::tempdir().unwrap();
    let (d, token, _) = a_work_node(t.path(), Handle::BuilderAgent);
    assert_eq!(finding(&d, &token, 0).0, 0);
    let wait = |i| {
        let f = std::fs::File::options()
            .read(true)
            .write(true)
            .open(if d.join("work/.lock").is_dir() {
                d.join("work/.lock/writer")
            } else {
                d.join("work/.lock")
            })
            .unwrap();
        f.try_lock().unwrap();
        assert_eq!(finding(&d, &token, i).0, 3, "queued");
        f.unlock().unwrap();
    };
    let set = |tenant| {
        let more = [
            "--tenant",
            tenant,
            "--no-handle",
            "--synthetic",
            "no",
            "--auditors-read-v2",
        ];
        names(&d, &[&WORK[..], &more].concat())
    };
    wait(1);
    let before = all(&d);
    let (code, _, err) = set("acme");
    assert_eq!(code, 1);
    assert!(err.contains("work replay"), "{err}");
    assert_eq!(all(&d), before);
    assert_eq!(run(&d, &["work", "replay"], &[], "").0, 0);
    assert_eq!(set("acme").0, 0);
    // now over a later change of the names, and for a word
    wait(2);
    assert_eq!(set("beta").0, 0);
    let actor = ["--list", "actor", "--word", "x-a", "--forever"];
    let (code, _, err) = word(&d, &[&WORK[..], &actor].concat());
    assert_eq!(code, 0, "{err}");
    assert_eq!(outbox_pending(&d), 1);
    let (code, out, _) = run(&d, &["work", "replay"], &[], "");
    assert_eq!((code, out.trim()), (0, "appended 1"));
    let (code, out, _) = run(&d, &["work", "verify"], &[], "");
    assert_eq!(code, 0);
    assert!(out.starts_with("OK records=6 checkpoints=6 "), "{out}");
    let last = work_store(&d).record(5).unwrap();
    let (last, _) = decode_record(&last).unwrap();
    assert!(last.contains(r#""tenant":"beta""#), "{last}");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn k4_a_subject_that_writes_as_a_word_version_2_does_not_have_stops_the_switch() {
    let t = tempfile::tempdir().unwrap();
    let (d, token, _) = a_work_node(t.path(), Handle::LogSigner);
    assert_eq!(finding(&d, &token, 0).0, 0);
    let before = all(&d);
    for last in [&[][..], &["--auditors-read-v2"]] {
        let (code, _, err) = names(&d, &[&WORK[..], &NAMES, last].concat());
        assert_eq!(code, 1);
        assert!(err.contains("work configure"), "{err}");
    }
    assert_eq!(all(&d), before);
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn k5_approvals_go_on_beside_a_named_work_ledger() {
    let t = tempfile::tempdir().unwrap();
    let (d, token, _) = a_work_node(t.path(), Handle::BuilderAgent);
    let (asks, says) = (Probe::spawn(), Probe::spawn());
    let mut people = Directory::new();
    for (k, role, may_approve) in [
        (&asks, Role::Ai, vec![]),
        (&says, Role::Human, vec![ActionClass::Merge]),
    ] {
        people.add(Actor {
            pubkey_hex: k.pubkey_hex(),
            role,
            may_approve,
            may_attest_for: vec![],
            revoked_at: None,
        });
    }
    set_directory(&d, &people).unwrap();
    let id = |k: &Probe| entropa_approvals::key_id(&k.pubkey_hex());
    let approve = |k: &Probe, e: &Event| {
        let text = encode(&sign(k, e).unwrap()).unwrap();
        run(&d, &["work", "approve"], &[], &text)
    };
    let node = entropa_gate::work::node_id(&d).unwrap();
    let hash = "ab".repeat(32);
    let ask = |t| {
        Event::request_v3(
            &node,
            &id(&asks),
            t,
            ActionClass::Merge,
            &hash,
            "work",
            3600,
        )
    };
    let first = ask(now() - 9);
    assert_eq!(approve(&asks, &first).0, 0);
    let named = names(&d, &[&WORK[..], &NAMES, &["--auditors-read-v2"]].concat());
    assert_eq!(named.0, 0, "{}", named.2);
    assert_eq!(finding(&d, &token, 0).0, 0);
    let yes = Event::approve(&id(&says), now(), &first.request_id, None, None).v3();
    assert_eq!(approve(&says, &yes).0, 0);
    let (code, _, err) = approve(&asks, &ask(now() - 3));
    assert_eq!(code, 0, "{err}");
    assert_eq!(read_approvals(&d).unwrap().len(), 3);
    assert!(!d.join("approvals/ledger.id").exists());
}

fn work_store(d: &Path) -> entropa_ledger::FileStore {
    entropa_ledger::FileStore::open_if_there(&d.join("work"))
        .unwrap()
        .unwrap()
}

/// One event of `x-late` in the outbox: made as the program makes it, then given the other writer.
fn one_waits(d: &Path, token: &Path) -> std::path::PathBuf {
    let f = std::fs::File::options()
        .write(true)
        .open(if d.join("work/.lock").is_dir() {
            d.join("work/.lock/writer")
        } else {
            d.join("work/.lock")
        })
        .unwrap();
    f.try_lock().unwrap();
    assert_eq!(finding(d, token, 7).0, 3, "queued");
    let at = std::fs::read_dir(d.join("outbox"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "json"))
        .unwrap();
    let text = std::fs::read_to_string(&at).unwrap();
    assert_eq!(text.matches("builder-agent").count(), 1, "{text}");
    std::fs::write(&at, text.replace("builder-agent", "x-late")).unwrap();
    // given up by name: a program another test starts at this moment holds a copy of the open file until it runs
    f.unlock().unwrap();
    at
}
fn work_names(d: &Path) -> (i32, String, String) {
    names(d, &[&WORK[..], &NAMES, &["--auditors-read-v2"]].concat())
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn k6_the_word_an_event_waits_for_can_be_defined_while_it_waits() {
    let t = tempfile::tempdir().unwrap();
    let (d, token, _) = a_work_node(t.path(), Handle::BuilderAgent);
    assert_eq!(finding(&d, &token, 0).0, 0);
    assert_eq!(work_names(&d).0, 0);
    one_waits(&d, &token);
    let (code, _, err) = run(&d, &["work", "replay"], &[], "");
    assert_eq!(code, 1);
    assert!(err.contains("entropa-gate word"), "{err}");
    assert_eq!(outbox_pending(&d), 1);
    let w = ["--list", "actor", "--word", "x-late"];
    assert_eq!(word(&d, &[&WORK[..], &w].concat()).0, 2, "shown");
    let (code, _, err) = word(&d, &[&WORK[..], &w, &["--forever"]].concat());
    assert_eq!(code, 0, "{err}");
    let (code, out, _) = run(&d, &["work", "replay"], &[], "");
    assert_eq!((code, out.trim()), (0, "appended 1"));
    let (_, out, _) = run(&d, &["work", "verify"], &[], "");
    assert!(out.starts_with("OK records=4 checkpoints=4 "), "{out}");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn k7_an_event_no_version_1_ledger_takes_is_moved_aside_by_hand_and_the_switch_goes_on() {
    let t = tempfile::tempdir().unwrap();
    let (d, token, _) = a_work_node(t.path(), Handle::BuilderAgent);
    assert_eq!(finding(&d, &token, 0).0, 0);
    let at = one_waits(&d, &token);
    for _ in 0..2 {
        assert_eq!(run(&d, &["work", "replay"], &[], "").0, 1);
        assert_eq!(outbox_pending(&d), 1);
        let (code, _, err) = work_names(&d);
        assert_eq!(code, 1);
        assert!(err.contains("work replay"), "{err}");
    }
    // the way out of docs/RUNBOOK-FAILURES.md: nothing is lost, and the event is not recorded
    std::fs::create_dir_all(d.join("outbox/stuck")).unwrap();
    std::fs::rename(&at, d.join("outbox/stuck").join(at.file_name().unwrap())).unwrap();
    assert_eq!(work_names(&d).0, 0);
    assert_eq!(finding(&d, &token, 1).0, 0);
    let (_, out, _) = run(&d, &["work", "status"], &[], "");
    assert!(out.contains("stuck"), "{out}");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn k8_events_that_wait_behind_a_stopped_switch_do_not_keep_it_from_being_finished() {
    let t = tempfile::tempdir().unwrap();
    let (d, token, _) = a_work_node(t.path(), Handle::BuilderAgent);
    assert_eq!(finding(&d, &token, 0).0, 0);
    // stopped after its first step
    std::fs::write(d.join("work/ledger.id"), r#"{"format":4,"records":2}"#).unwrap();
    {
        let f = std::fs::File::options()
            .write(true)
            .open(d.join("work/.lock"))
            .unwrap();
        f.try_lock().unwrap();
        assert_eq!(finding(&d, &token, 1).0, 3, "queued");
        f.unlock().unwrap();
    }
    assert_eq!(run(&d, &["work", "replay"], &[], "").0, 1);
    assert_eq!(outbox_pending(&d), 1);
    let (code, _, err) = work_names(&d);
    assert_eq!(code, 0, "{err}");
    let (code, out, _) = run(&d, &["work", "replay"], &[], "");
    assert_eq!((code, out.trim()), (0, "appended 1"));
    let (_, out, _) = run(&d, &["work", "verify"], &[], "");
    assert!(out.starts_with("OK records=3 checkpoints=3 "), "{out}");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn n12_names_in_force_already_still_put_the_lock_folder_back() {
    let t = tempfile::tempdir().unwrap();
    let d = a_node(t.path());
    assert_eq!(record(&d, REQUEST).0, 0);
    switch(&d);
    let lock = d.join("ledger/.lock");
    std::fs::rename(&lock, t.path().join("aside")).unwrap();
    // a copy without the names that begin with a dot, then a program built before version 2 that only opened it
    for file in [false, true] {
        if file {
            std::fs::rename(&lock, t.path().join("aside2")).unwrap();
            std::fs::write(&lock, "").unwrap();
        }
        let (code, out, err) = names(&d, &[&NAMES[..], &["--auditors-read-v2"]].concat());
        assert_eq!((code, err.as_str()), (0, ""));
        assert!(out.starts_with("already in force"), "{out}");
        assert!(lock.is_dir(), "{file}");
    }
    assert!(verify(&d).1.starts_with("OK records=2 "));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn n13_a_wrong_header_is_named() {
    let t = tempfile::tempdir().unwrap();
    let (d, token, _) = a_work_node(t.path(), Handle::BuilderAgent);
    assert_eq!(record(&d, REQUEST).0, 0);
    assert_eq!(finding(&d, &token, 0).0, 0);
    // the right text but for one space, half of it, and none
    for header in [r#"{"format":4, "records":2}"#, r#"{"format":4,"#, ""] {
        for ledger in ["ledger", "work"] {
            std::fs::write(d.join(ledger).join("ledger.id"), header).unwrap();
        }
        for (code, out, err) in [
            verify(&d),
            run(&d, &["work", "verify"], &[], ""),
            run(&d, &["status"], &[], ""),
            record(&d, REQUEST),
            names(&d, &NAMES),
            work_names(&d),
        ] {
            assert_ne!(code, 0, "{out}");
            assert!(err.contains("ledger.id"), "{header}: {err}");
        }
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn k8_a_work_ledger_is_named_only_on_a_node_that_is_set_up_for_work() {
    let t = tempfile::tempdir().unwrap();
    let d = a_node(t.path());
    let issuer = t.path().join("issuer.pub");
    std::fs::write(&issuer, Probe::spawn().pubkey_hex()).unwrap();
    let last = ["--auditors-read-v2"];
    let name_it = |last: &[&str]| names(&d, &[&WORK[..], &NAMES, last].concat());
    let refused = |what: &str| {
        let before = all(&d);
        for last in [&[][..], &last] {
            let (code, out, err) = name_it(last);
            assert_eq!((code, out.as_str()), (1, ""), "{what}: {err}");
            assert!(err.contains("entropa-gate work configure"), "{what}: {err}");
        }
        assert_eq!(all(&d), before, "{what}: something was written");
    };
    refused("never set up");
    // the decision ledger needs no such thing
    assert_eq!(names(&d, &[&NAMES[..], &last].concat()).0, 0);
    // set up without a writer, so that the first one can be an own word
    let more = [
        "--issuer",
        issuer.to_str().unwrap(),
        "--audience",
        "synthetic",
    ];
    let (code, _, err) = run(&d, &["work", "configure"], &more, "");
    assert_eq!(code, 0, "{err}");
    for half in ["node.pub", "work-trust.json"] {
        let (at, aside) = (d.join(half), t.path().join("aside"));
        std::fs::rename(&at, &aside).unwrap();
        refused(half);
        std::fs::rename(&aside, &at).unwrap();
    }
    let (code, _, err) = name_it(&last);
    assert_eq!(code, 0, "{err}");
    let actor = ["--list", "actor", "--word", "x-night-bot", "--forever"];
    assert_eq!(word(&d, &[&WORK[..], &actor].concat()).0, 0);
    let (code, _, err) = writes_as(t.path(), &d, "x-night-bot");
    assert_eq!(code, 0, "{err}");
    let (code, out, _) = run(&d, &["work", "verify"], &[], "");
    assert_eq!(code, 0);
    assert!(out.starts_with("OK records=2 checkpoints=2 root="), "{out}");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn n30_a_program_that_records_in_its_own_process_does_not_read_the_whole_ledger_each_time() {
    let t = tempfile::tempdir().unwrap();
    let d = a_node(t.path());
    switch(&d);
    let mut times = Vec::new();
    for _ in 0..500 {
        let start = std::time::Instant::now();
        entropa_gate::node::record(&d, REQUEST).unwrap();
        times.push(start.elapsed().as_secs_f64());
    }
    let (first, last): (f64, f64) = (times[1..=100].iter().sum(), times[400..].iter().sum());
    assert!(
        last <= 2.0 * first,
        "the first 100 took {first:.3} s, the last 100 {last:.3} s"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn n31_a_ledger_that_lost_its_header_is_called_that_by_every_command() {
    let t = tempfile::tempdir().unwrap();
    let d = a_node(t.path());
    switch(&d);
    std::fs::remove_file(d.join("ledger/ledger.id")).unwrap();
    std::fs::rename(d.join("ledger/.lock"), d.join("lock.away")).unwrap();
    let was = std::fs::read(d.join("ledger/records.log")).unwrap();
    let own = REQUEST.replace("nl_query", "x-a");
    let w = ["--list", "label", "--word", "x-a", "--forever"];
    for (code, out, err) in [record(&d, REQUEST), record(&d, &own), word(&d, &w)] {
        assert_eq!(code, 1, "{out}");
        assert!(
            err.contains("its header (ledger.id)") && err.contains("is gone"),
            "{err}"
        );
    }
    assert!(std::fs::read(d.join("ledger/records.log")).unwrap() == was);
}
