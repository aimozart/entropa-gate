//! `work verify` names the log key its verdict rests on, as the node's own `verify` does: `--log-key FINGERPRINT` is checked
//! against the fingerprint of the copy's `node.pub` before anything is verified (another key is refused), the verdict line
//! says which key was pinned, and without a pin the verdict line says the key is not pinned (never silent). Test keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_tokens::{empty_revocations, issue_a, Claims, Tier};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const AUD: &str = "work-node-1";
const C1: &str = "1111111111111111111111111111111111111111";
const C2: &str = "2222222222222222222222222222222222222222";
const H1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Run the gate with `args` and `stdin`; returns (exit code, stdout, stderr).
fn gate(args: &[&str], stdin: &str) -> (i32, String, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    let o = c.wait_with_output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

struct Node {
    _t: tempfile::TempDir,
    root: PathBuf,
    dir: String,
    issuer: Probe,
}
impl Node {
    fn p(&self, name: &str) -> String {
        self.root.join(name).to_str().unwrap().to_string()
    }
    /// A token for `subject` with `record:<type>` actions, written to a file; returns the path.
    fn token(&self, n: u32, subject: &str, types: &[&str]) -> String {
        let mut actions: Vec<String> = types.iter().map(|t| format!("record:{t}")).collect();
        actions.sort();
        let t = issue_a(
            &self.issuer,
            &Claims {
                token_id: format!("{n:032x}"),
                subject: subject.into(),
                tier: Tier::T1,
                corpora: vec![],
                actions,
                spend_cap: 0,
                rate_cap: 120,
                not_before: now() - 60,
                expiry: now() + 3600,
                audience: AUD.into(),
                parent: None,
            },
        )
        .unwrap();
        let path = self.p(&format!("token-{n}.bin"));
        std::fs::write(&path, t).unwrap();
        path
    }
}

/// An initialised node with the work trust set through the command line.
fn node() -> Node {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().to_path_buf();
    let dir = root.join("node").to_str().unwrap().to_string();
    assert_eq!(gate(&["init", "--dir", &dir], "").0, 0);
    let issuer = Probe::spawn();
    let n = Node {
        _t: t,
        root,
        dir,
        issuer,
    };
    std::fs::write(n.p("issuer.pub"), n.issuer.pubkey_hex()).unwrap();
    std::fs::write(n.p("revocations.bin"), empty_revocations(&n.issuer, now())).unwrap();
    let (code, out, err) = gate(
        &[
            "work",
            "configure",
            "--dir",
            &n.dir,
            "--issuer",
            &n.p("issuer.pub"),
            "--audience",
            AUD,
            "--subject",
            "alice=orchestrator-agent",
            "--subject",
            "bob=builder-agent",
        ],
        "",
    );
    assert_eq!((code, out.trim(), err.as_str()), (0, "configured", ""));
    let (code, out, _) = gate(
        &[
            "work",
            "revocations",
            "--dir",
            &n.dir,
            "--file",
            &n.p("revocations.bin"),
        ],
        "",
    );
    assert_eq!((code, out.trim()), (0, "stored"));
    n
}

fn red(commit: &str) -> String {
    format!(
        r#"{{"event":"red_commit","commit":"{commit}","branch_sha256":"{H1}","failing":3,"total":9}}"#
    )
}

/// A node with two red commits recorded; returns it and the fingerprint of its log key (from its `node.pub`).
fn recorded() -> (Node, String) {
    let n = node();
    let bob = n.token(1, "bob", &["red_commit"]);
    assert_eq!(
        gate(
            &["work", "record", "--dir", &n.dir, "--token", &bob],
            &red(C1)
        )
        .0,
        0
    );
    assert_eq!(
        gate(
            &["work", "record", "--dir", &n.dir, "--token", &bob],
            &red(C2)
        )
        .0,
        0
    );
    let fp = fingerprint(&n.dir);
    (n, fp)
}

fn fingerprint(dir: &str) -> String {
    let pk = std::fs::read_to_string(Path::new(dir).join("node.pub")).unwrap();
    entropa_approvals::key_id(pk.trim())
}

fn last_line(s: &str) -> &str {
    s.trim_end().lines().last().unwrap_or("")
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn wp1_without_a_pin_the_verdict_says_the_key_is_not_pinned() {
    let (n, _) = recorded();
    let (code, out, _) = gate(&["work", "verify", "--dir", &n.dir], "");
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with("OK records=2 "), "{out}");
    assert_eq!(last_line(&out), "Unpinned (no key given)", "{out}");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn wp2_the_right_pin_is_named_in_the_verdict() {
    let (n, fp) = recorded();
    let (code, out, err) = gate(&["work", "verify", "--dir", &n.dir, "--log-key", &fp], "");
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.starts_with("OK records=2 "), "{out}");
    assert_eq!(
        last_line(&out),
        format!("Verified against log key {fp}"),
        "{out}"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn wp3_another_key_is_refused_before_anything_is_verified() {
    let (n, fp) = recorded();
    let first = if fp.as_bytes()[0] == b'0' { '1' } else { '0' };
    let other = format!("{first}{}", &fp[1..]);
    let (code, out, err) = gate(
        &["work", "verify", "--dir", &n.dir, "--log-key", &other],
        "",
    );
    assert_eq!((code, out.as_str()), (1, ""), "{err}");
    assert!(err.contains("is not the pinned key"), "{err}");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn wp4_an_export_without_the_private_key_is_checked_against_the_pin() {
    let (n, fp) = recorded();
    let out_dir = n.p("export");
    assert_eq!(
        gate(&["work", "export", "--dir", &n.dir, "--out", &out_dir], "").0,
        0
    );
    let (code, out, err) = gate(&["work", "verify", "--dir", &out_dir, "--log-key", &fp], "");
    assert_eq!(code, 0, "{out}{err}");
    assert_eq!(
        last_line(&out),
        format!("Verified against log key {fp}"),
        "{out}"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn wp5_a_pin_that_is_not_a_fingerprint_is_a_usage_error() {
    // the key is random; about one fingerprint in 1,800 has digits only, and is the same in upper case
    let (n, fp) = loop {
        let (n, fp) = recorded();
        if fp.bytes().any(|b| b.is_ascii_lowercase()) {
            break (n, fp);
        }
    };
    for bad in [&fp[..15], &fp.to_uppercase(), "zzzzzzzzzzzzzzzz"] {
        assert_eq!(
            gate(&["work", "verify", "--dir", &n.dir, "--log-key", bad], "").0,
            2,
            "{bad}"
        );
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn wp6_an_extension_check_also_ends_with_the_verdict() {
    let n = node();
    let bob = n.token(1, "bob", &["red_commit"]);
    let (_, out, _) = gate(
        &["work", "record", "--dir", &n.dir, "--token", &bob],
        &red(C1),
    );
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    let root = v["root"].as_str().unwrap().to_string();
    assert_eq!(
        gate(
            &["work", "record", "--dir", &n.dir, "--token", &bob],
            &red(C2)
        )
        .0,
        0
    );
    let fp = fingerprint(&n.dir);
    let (code, out, err) = gate(
        &[
            "work",
            "verify",
            "--dir",
            &n.dir,
            "--size",
            "1",
            "--root",
            &root,
            "--log-key",
            &fp,
        ],
        "",
    );
    assert_eq!(code, 0, "{out}{err}");
    assert!(
        out.lines().next().unwrap_or("").ends_with("extends=1"),
        "{out}"
    );
    assert_eq!(
        last_line(&out),
        format!("Verified against log key {fp}"),
        "{out}"
    );
}
