//! The verify commands name the log key the verdict rests on: with `--log-key FINGERPRINT` a ledger signed by that key
//! prints `Verified against log key FINGERPRINT` after its OK line, a ledger signed by another key is refused (non-zero,
//! no OK line), and a malformed fingerprint is refused; without it the OK line is followed by `Unpinned (no key given)`.
//! Synthetic data and a throwaway node key only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(unix)] // makes a node key file, and key files are refused off Unix (no owner-only access check there yet)
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const REQ: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"How many claims were denied by payer?","output":"SELECT payer, COUNT(*) FROM platinum.denials GROUP BY payer LIMIT 100","run_id":"run-2026-11-05-s","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":120,"output_tokens":40,"cost_micro_usd":90}"#;
const VERIFY: [(&str, &str); 3] = [
    ("verify", "decisions"),
    ("verify-evidence", "evidence"),
    ("verify-council", "council"),
];

fn dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("pin-{name}-{}-{nanos}", std::process::id()))
}
fn run(args: &[&str], stdin: Option<&str>) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_entropa-platinum"));
    c.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    if let Some(s) = stdin {
        child.stdin.take().unwrap().write_all(s.as_bytes()).unwrap();
    } else {
        drop(child.stdin.take());
    }
    child.wait_with_output().unwrap()
}
fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).to_string()
}
/// A node with two decision records; returns its directory.
fn node(name: &str) -> PathBuf {
    let d = dir(name);
    let ds = d.to_str().unwrap();
    assert!(run(&["init", ds], None).status.success());
    // the council ledger's key is optional and not made by init
    assert!(run(&["keys-add", ds, "council"], None).status.success());
    for _ in 0..2 {
        assert!(run(&["log", ds], Some(REQ)).status.success());
    }
    d
}
/// The fingerprint of the key that signs `ledger` in `d`, from the node's own `pubkey` command.
fn fingerprint(d: &std::path::Path, ledger: &str) -> String {
    let o = run(&["pubkey", d.to_str().unwrap(), ledger], None);
    assert!(o.status.success());
    entropa_approvals::key_id(out(&o).trim())
}

#[test]
fn cp1_without_a_pin_the_ok_line_is_followed_by_unpinned() {
    let d = node("cp1");
    for (cmd, _) in VERIFY {
        let o = run(&[cmd, d.to_str().unwrap()], None);
        assert!(o.status.success(), "{cmd}");
        let lines: Vec<String> = out(&o).lines().map(str::to_string).collect();
        assert!(lines[0].starts_with("OK records="), "{cmd}: {lines:?}");
        assert_eq!(lines[1..], ["Unpinned (no key given)".to_string()], "{cmd}");
    }
}

#[test]
fn cp2_the_right_pin_is_named_after_the_ok_line() {
    let d = node("cp2");
    for (cmd, ledger) in VERIFY {
        let fp = fingerprint(&d, ledger);
        assert_eq!(fp.len(), 16);
        let o = run(&[cmd, d.to_str().unwrap(), "--log-key", &fp], None);
        assert!(
            o.status.success(),
            "{cmd}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        let lines: Vec<String> = out(&o).lines().map(str::to_string).collect();
        assert!(lines[0].starts_with("OK records="), "{cmd}: {lines:?}");
        assert_eq!(
            lines[1..],
            [format!("Verified against log key {fp}")],
            "{cmd}"
        );
    }
}

#[test]
fn cp3_a_wrong_pin_fails_closed() {
    let d = node("cp3");
    for (cmd, ledger) in VERIFY {
        let fp = fingerprint(&d, ledger);
        let wrong = if fp == "0123456789abcdef" {
            "fedcba9876543210"
        } else {
            "0123456789abcdef"
        };
        let o = run(&[cmd, d.to_str().unwrap(), "--log-key", wrong], None);
        assert!(!o.status.success(), "{cmd} accepted a wrong pin");
        assert!(
            !out(&o).contains("OK records") && !out(&o).contains("Verified"),
            "{cmd}: {}",
            out(&o)
        );
    }
}

#[test]
fn cp4_a_malformed_pin_or_a_stray_word_is_refused() {
    let d = node("cp4");
    let ds = d.to_str().unwrap();
    let fp = fingerprint(&d, "decisions");
    for bad in [
        vec!["verify", ds, "--log-key"],
        vec!["verify", ds, "--log-key", &fp[..15]],
        vec!["verify", ds, "--log-key", "0123456789ABCDEF"],
        vec!["verify", ds, "--log-key", "0123456789abcdeg"],
        vec!["verify", ds, "--log-key", &fp, "--log-key", &fp],
        vec!["verify", ds, "extra"],
    ] {
        let o = run(&bad, None);
        assert!(!o.status.success(), "{bad:?}");
        assert!(!out(&o).contains("OK records"), "{bad:?}: {}", out(&o));
    }
}
