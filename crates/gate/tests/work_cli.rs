//! The `work` command line: configure the node's trust, record a work event read on stdin under a token file, replay the outbox,
//! verify (and check that a later copy extends a root verified before), export without private keys, set the approvals directory
//! and record a signed approval. Exit codes: 0 ok, 1 refused or failed, 2 usage, 3 queued. Test keys only; no network.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod in_version_3;
mod utc;
use entropa_approvals::{
    encode as encode_approval, sign as sign_approval, ActionClass, Actor, Directory,
    Event as ApprovalEvent, Role,
};
use entropa_core::Probe;
use entropa_tokens::{empty_revocations, issue_a, Claims, Tier};
use in_version_3::InVersion3;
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

fn record(n: &Node, token: &str, request: &str) -> (i32, String, String) {
    gate(
        &["work", "record", "--dir", &n.dir, "--token", token],
        request,
    )
}

fn verify(dir: &str) -> (i32, String, String) {
    gate(&["work", "verify", "--dir", dir], "")
}

fn files(d: &Path) -> Vec<PathBuf> {
    let mut out = vec![];
    for e in std::fs::read_dir(d).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(files(&p));
        } else {
            out.push(p);
        }
    }
    out
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c1_record_reads_one_request_on_stdin_and_prints_the_receipt_then_verify_counts_it() {
    let n = node();
    let bob = n.token(1, "bob", &["red_commit"]);
    let (code, out, err) = record(&n, &bob, &red(C1));
    assert_eq!((code, err.as_str()), (0, ""), "{out}");
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["index"], 0);
    assert_eq!(v["size"], 1);
    let root = v["root"].as_str().unwrap();
    assert_eq!(root.len(), 64);
    let (code, out, _) = verify(&n.dir);
    assert_eq!(code, 0);
    assert!(out.starts_with("OK records=1 "), "{out}");
    assert!(
        out.lines()
            .next()
            .unwrap_or("")
            .ends_with(&format!("root={root}")),
        "{out}"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c2_a_refused_record_exits_1_with_its_code_only_and_writes_nothing() {
    let n = node();
    let bob = n.token(1, "bob", &["red_commit"]);
    let merged = format!(r#"{{"event":"pr_merged","pr":18,"merge_commit":"{C2}"}}"#);
    let (code, out, err) = record(&n, &bob, &merged);
    assert_eq!(
        (code, out.as_str(), err.trim()),
        (1, "", "refused: action_not_allowed")
    );
    let (code, _, err) = record(&n, &bob, "not json");
    assert_eq!((code, err.trim()), (1, "refused: bad_event"));
    // the request is never echoed
    let (code, _, err) = record(&n, &bob, r#"{"event":"red_commit","secret":"hunter2"}"#);
    assert_eq!(code, 1);
    assert!(!err.contains("hunter2"));
    // the next good record is the first one
    let (code, out, _) = record(&n, &bob, &red(C1));
    assert_eq!(code, 0);
    assert!(out.contains(r#""index":0"#), "{out}");
}

/// The ledger files in `dir` made read-only, with their modes as they were. Since the writer's lock file is kept between
/// opens, a read-only ledger directory alone no longer stops an append into its files, which already exist.
#[cfg(unix)]
fn ledger_files_read_only(dir: &Path) -> Vec<(PathBuf, u32)> {
    use std::os::unix::fs::PermissionsExt;
    let mut was = Vec::new();
    for f in ["records.log", "checkpoints.log"] {
        let p = dir.join(f);
        if let Ok(m) = std::fs::metadata(&p) {
            was.push((p.clone(), m.permissions().mode()));
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
        }
    }
    was
}
/// Put back the modes `ledger_files_read_only` changed.
#[cfg(unix)]
fn ledger_files_restore(was: Vec<(PathBuf, u32)>) {
    use std::os::unix::fs::PermissionsExt;
    for (p, mode) in was {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }
}

// Unix only: makes a node key and changes a directory's permission bits
#[cfg(unix)]
#[test]
fn c3_an_unwritable_ledger_queues_with_exit_3_and_replay_appends_it_once() {
    use std::os::unix::fs::PermissionsExt;
    let n = node();
    let bob = n.token(1, "bob", &["red_commit"]);
    assert_eq!(record(&n, &bob, &red(C1)).0, 0);
    let w = Path::new(&n.dir).join("work");
    std::fs::set_permissions(&w, std::fs::Permissions::from_mode(0o500)).unwrap();
    let was = ledger_files_read_only(&w);
    let (code, out, err) = record(&n, &bob, &red(C2));
    ledger_files_restore(was);
    std::fs::set_permissions(&w, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!((code, out.as_str(), err.trim()), (3, "", "queued"));
    let replay = || gate(&["work", "replay", "--dir", &n.dir], "");
    assert_eq!(replay().1.trim(), "appended 1");
    assert_eq!(replay().1.trim(), "appended 0");
    assert!(verify(&n.dir).1.starts_with("OK records=2 "));
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c4_verify_with_a_size_and_root_checks_that_the_ledger_extends_them() {
    let n = node();
    let bob = n.token(1, "bob", &["red_commit"]);
    let (_, out, _) = record(&n, &bob, &red(C1));
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    let first = v["root"].as_str().unwrap().to_string();
    assert_eq!(record(&n, &bob, &red(C2)).0, 0);
    let ext = |size: &str, root: &str| {
        gate(
            &[
                "work", "verify", "--dir", &n.dir, "--size", size, "--root", root,
            ],
            "",
        )
    };
    let (code, out, _) = ext("1", &first);
    assert_eq!(code, 0);
    assert!(
        out.lines().next().unwrap_or("").ends_with("extends=1"),
        "{out}"
    );
    assert_eq!(ext("1", H1).0, 1, "another root does not extend");
    assert_eq!(ext("3", &first).0, 1, "a shorter ledger does not extend");
    assert_eq!(
        gate(&["work", "verify", "--dir", &n.dir, "--size", "1"], "").0,
        2,
        "a size without a root is a usage error"
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c5_an_export_holds_no_private_key_verifies_from_the_copy_and_a_changed_byte_fails() {
    let n = node();
    let bob = n.token(1, "bob", &["red_commit"]);
    assert_eq!(record(&n, &bob, &red(C1)).0, 0);
    assert_eq!(record(&n, &bob, &red(C2)).0, 0);
    let out = n.p("export");
    let (code, msg, _) = gate(&["work", "export", "--dir", &n.dir, "--out", &out], "");
    assert_eq!((code, msg.trim()), (0, "exported"));
    let key = std::fs::read_to_string(Path::new(&n.dir).join("platinum.key")).unwrap();
    for f in files(Path::new(&out)) {
        assert_ne!(f.file_name().unwrap(), "platinum.key");
        assert!(!std::fs::read_to_string(&f)
            .unwrap_or_default()
            .contains(key.trim()));
    }
    assert!(verify(&out).1.starts_with("OK records=2 "));
    let rec = Path::new(&out).join("work/records.log");
    let mut b = std::fs::read(&rec).unwrap();
    b[10] = if b[10] == b'0' { b'1' } else { b'0' };
    std::fs::write(&rec, b).unwrap();
    let (code, out, _) = verify(&out);
    assert_eq!((code, out.as_str()), (1, ""));
}

// Runs off Unix: every case is a usage error refused before any key is touched
#[test]
fn c6_usage_errors_exit_2() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path().to_str().unwrap();
    for args in [
        vec!["work"],
        vec!["work", "nonsense", "--dir", d],
        vec!["work", "record", "--dir", d],
        vec!["work", "record", "--dir", d, "--token", "x", "--token", "y"],
        vec!["work", "verify", "--dir", d, "--dir", d],
        vec!["work", "verify", "--dir", d, "extra"],
        vec!["work", "export", "--dir", d],
        vec!["work", "configure", "--dir", d, "--issuer", "x"],
        vec!["work", "approve", "--dir", d, "--unknown", "x"],
    ] {
        assert_eq!(gate(&args, "").0, 2, "{args:?}");
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c7_the_directory_is_set_from_a_file_and_a_signed_approval_is_recorded_from_stdin() {
    let n = node();
    let human = Probe::from_signing_key_hex(&"0c".repeat(32)).unwrap();
    let bob = Probe::from_signing_key_hex(&"0b".repeat(32)).unwrap();
    let mut d = Directory::new();
    let human_id = d.add(Actor {
        pubkey_hex: human.pubkey_hex(),
        role: Role::Human,
        may_approve: vec![ActionClass::Merge],
        may_attest_for: vec![],
        revoked_at: None,
    });
    let bob_id = d.add(Actor {
        pubkey_hex: bob.pubkey_hex(),
        role: Role::Ai,
        may_approve: vec![],
        may_attest_for: vec![],
        revoked_at: None,
    });
    // the file format is the one the library writes
    let scratch = n.root.join("scratch");
    std::fs::create_dir_all(&scratch).unwrap();
    entropa_gate::work::set_directory(&scratch, &d).unwrap();
    let file = scratch.join("approvals-directory.json");
    let (code, out, _) = gate(
        &[
            "work",
            "directory",
            "--dir",
            &n.dir,
            "--file",
            file.to_str().unwrap(),
        ],
        "",
    );
    assert_eq!((code, out.trim()), (0, "stored"));
    let t = now();
    let node = entropa_approvals::node_id(
        std::fs::read_to_string(Path::new(&n.dir).join("node.pub"))
            .unwrap()
            .trim(),
    );
    let ask = ApprovalEvent::request_v3(&node, &bob_id, t, ActionClass::Merge, H1, "work", 3600);
    let ok = |k: &Probe, e: &ApprovalEvent| encode_approval(&sign_approval(k, e).unwrap()).unwrap();
    let approve = |s: &str| gate(&["work", "approve", "--dir", &n.dir], s);
    let terms = format!(
        "request={} class=merge subject={H1} ref=work valid_for_secs=3600 expires={}\n\
         asked by {bob_id} (ai) for node {node}, usable for 1 hour, until {}",
        ask.request_id,
        t + 3600,
        utc::utc(t + 3600)
    );
    assert_eq!(
        approve(&ok(&bob, &ask)).1.trim(),
        format!("recorded index=0\n{terms}")
    );
    let yes = ApprovalEvent::approve(&human_id, t + 1, &ask.request_id, None, None).v3();
    let mut bad = ok(&human, &yes);
    let at = bad.rfind("\"sig\"").unwrap() + 12;
    let c = bad.as_bytes()[at];
    bad.replace_range(at..at + 1, if c == b'0' { "1" } else { "0" });
    let (code, _, err) = approve(&bad);
    assert_eq!((code, err.trim()), (1, "refused: bad_signature"));
    assert_eq!(
        approve(&ok(&human, &yes)).1.trim(),
        format!("recorded index=1\n{terms}")
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c8_the_record_command_never_prints_the_token() {
    let n = node();
    let bob = n.token(1, "bob", &["red_commit"]);
    let token_hex = hex::encode(std::fs::read(&bob).unwrap());
    for req in [red(C1), "{}".to_string()] {
        let (_, out, err) = record(&n, &bob, &req);
        for s in [&out, &err] {
            assert!(!s.contains(&token_hex[..40]));
            assert!(!s.contains(&format!("{:032x}", 1)), "no token id: {s}");
        }
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c9_status_names_a_stuck_outbox_entry_with_its_reason_and_exits_1() {
    let n = node();
    let status = || gate(&["work", "status", "--dir", &n.dir], "");
    let (code, out, _) = status();
    assert_eq!((code, out.trim()), (0, "pending=0 stuck=0"));
    let ob = Path::new(&n.dir).join("outbox");
    std::fs::create_dir_all(ob.join("done")).unwrap();
    std::fs::write(ob.join("00000001.json"), b"{not json").unwrap();
    let bob = n.token(1, "bob", &["red_commit"]);
    assert_eq!(record(&n, &bob, &red(C1)).0, 0, "a later event is recorded");
    let (code, out, _) = status();
    assert_eq!(
        (code, out.trim()),
        (1, "pending=0 stuck=1\nstuck 00000001.json malformed")
    );
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c10_configure_again_is_refused_unless_replace_is_given() {
    let n = node();
    let args = |replace: bool| {
        let mut a = vec![
            "work",
            "configure",
            "--dir",
            &n.dir,
            "--issuer",
            "",
            "--audience",
            AUD,
            "--subject",
            "bob=builder-agent",
        ];
        if replace {
            a.push("--replace");
        }
        a.into_iter().map(String::from).collect::<Vec<_>>()
    };
    let issuer = n.p("issuer.pub");
    let run = |replace: bool| {
        let mut a = args(replace);
        a[5] = issuer.clone();
        let refs: Vec<&str> = a.iter().map(String::as_str).collect();
        gate(&refs, "")
    };
    assert_eq!(run(false).0, 1, "a second configure is refused");
    let (code, out, _) = run(true);
    assert_eq!((code, out.trim()), (0, "configured"));
    assert!(Path::new(&n.dir).join("work-trust.json.prev-1").is_file());
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c11_a_record_refused_for_its_revocation_list_says_what_to_do() {
    let n = node();
    let bob = n.token(1, "bob", &["red_commit"]);
    let p = Path::new(&n.dir).join("work-revocations.newest");
    let text = std::fs::read_to_string(&p).unwrap();
    let (key, time) = text.trim_end().split_once(' ').unwrap();
    let later = time.parse::<u64>().unwrap() + 5;
    for (stored, code) in [
        (format!("{key} {later}\n"), "refused: revocation_stale"),
        ("not a time\n".to_string(), "refused: revocation_invalid"),
    ] {
        std::fs::write(&p, stored).unwrap();
        let (exit, out, err) = record(&n, &bob, &red(C1));
        assert_eq!((exit, out.as_str()), (1, ""));
        let mut lines = err.lines();
        assert_eq!(lines.next(), Some(code));
        let what = lines.next().unwrap_or_default();
        assert!(
            what.contains("work revocations") && what.contains("newest list the issuer issued"),
            "{what:?}"
        );
        assert_eq!(lines.next(), None);
    }
}

/// Take the last checkpoint away, as a writer killed between a record and its checkpoint leaves the ledger.
#[cfg(unix)]
fn last_record_without_checkpoint(n: &Node) {
    let p = Path::new(&n.dir).join("work/checkpoints.log");
    let s = std::fs::read_to_string(&p).unwrap();
    let cut = s.trim_end_matches('\n').rfind('\n').map_or(0, |i| i + 1);
    std::fs::write(&p, &s[..cut]).unwrap();
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c12_record_and_replay_say_in_one_line_that_a_record_was_set_aside() {
    let n = node();
    let tok = n.token(2, "bob", &["red_commit"]);
    let said = |err: &str, file: &str| {
        err.lines().count() == 1 && err.starts_with("ledger: ") && err.contains(file)
    };
    for c in ["1", "2"] {
        let (code, _, err) = record(&n, &tok, &red(&c.repeat(40)));
        assert_eq!(
            (code, err.as_str()),
            (0, ""),
            "nothing set aside, nothing said"
        );
    }
    last_record_without_checkpoint(&n);
    let (code, out, err) = record(&n, &tok, &red(&"3".repeat(40)));
    assert_eq!(code, 0);
    assert!(out.starts_with(r#"{"index":1,"size":2,"root":""#), "{out}");
    assert!(
        said(&err, "records.log.uncovered-1"),
        "record said: {err:?}"
    );

    last_record_without_checkpoint(&n);
    let other = entropa_ledger::FileStore::open(&Path::new(&n.dir).join("work")).unwrap();
    assert_eq!(record(&n, &tok, &red(&"4".repeat(40))).0, 3);
    drop(other);
    let (code, out, err) = gate(&["work", "replay", "--dir", &n.dir], "");
    assert_eq!((code, out.trim()), (0, "appended 1"));
    assert!(
        said(&err, "records.log.uncovered-2"),
        "replay said: {err:?}"
    );
    assert_eq!(verify(&n.dir).0, 0);
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c12b_more_than_one_record_without_a_checkpoint_is_refused_and_the_message_says_where_to_read_on()
{
    let n = node();
    let tok = n.token(2, "bob", &["red_commit"]);
    let decision = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic","output":"o","run_id":"r","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;
    for c in ["1", "2", "3"] {
        assert_eq!(record(&n, &tok, &red(&c.repeat(40))).0, 0);
        assert_eq!(gate(&["record", "--dir", &n.dir], decision).0, 0);
    }
    let l = Path::new(&n.dir);
    for sub in ["work", "ledger"] {
        let (from, to) = (
            l.join(sub).join("checkpoints.log"),
            n.root.join(format!("{sub}-away")),
        );
        std::fs::rename(from, to).unwrap();
    }
    let kept = |sub: &str| std::fs::read(l.join(sub).join("records.log")).unwrap();
    let before = (kept("work"), kept("ledger"));
    let says = |sub: &str, (code, out, err): (i32, String, String)| {
        assert_eq!((code, out.as_str()), (1, ""), "{sub}: {err:?}");
        for part in [
            "records.log holds 3 records",
            "covers 0",
            "docs/RUNBOOK-FAILURES.md",
        ] {
            assert!(err.contains(part), "{sub}: no {part:?} in {err:?}");
        }
        assert!(err.contains(&format!("{sub}/records.log")), "{err:?}");
        assert_eq!(err.lines().count(), 1, "{err:?}");
        assert!(!l.join(sub).join("checkpoints.log").exists());
    };
    says("work", record(&n, &tok, &red(&"4".repeat(40))));
    says("ledger", gate(&["record", "--dir", &n.dir], decision));
    assert_eq!(
        (kept("work"), kept("ledger")),
        before,
        "the records changed"
    );
    // the way back: the checkpoints as they were
    for sub in ["work", "ledger"] {
        let (to, from) = (
            l.join(sub).join("checkpoints.log"),
            n.root.join(format!("{sub}-away")),
        );
        std::fs::rename(from, to).unwrap();
    }
    assert_eq!(record(&n, &tok, &red(&"4".repeat(40))).0, 0);
    assert_eq!(gate(&["record", "--dir", &n.dir], decision).0, 0);
    assert_eq!(verify(&n.dir).0, 0);
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c12c_a_cut_record_beside_a_whole_one_without_a_checkpoint_is_refused_and_nothing_is_moved() {
    let n = node();
    let tok = n.token(2, "bob", &["red_commit"]);
    let decision = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic","output":"o","run_id":"r","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;
    for c in ["1", "2", "3"] {
        assert_eq!(record(&n, &tok, &red(&c.repeat(40))).0, 0);
        assert_eq!(gate(&["record", "--dir", &n.dir], decision).0, 0);
    }
    let files = |sub: &str| {
        let mut v: Vec<_> = std::fs::read_dir(Path::new(&n.dir).join(sub))
            .unwrap()
            .map(|e| e.unwrap().path())
            .map(|p| (p.clone(), std::fs::read(p).unwrap()))
            .collect();
        v.sort();
        v
    };
    for sub in ["work", "ledger"] {
        let l = Path::new(&n.dir).join(sub);
        let text = std::fs::read_to_string(l.join("checkpoints.log")).unwrap();
        let first = text.split_inclusive('\n').next().unwrap();
        std::fs::write(l.join("checkpoints.log"), first).unwrap();
        let rec = std::fs::read(l.join("records.log")).unwrap();
        std::fs::write(l.join("records.log"), &rec[..rec.len() - 9]).unwrap();
        let before = files(sub);
        let (code, out, err) = if sub == "work" {
            record(&n, &tok, &red(&"4".repeat(40)))
        } else {
            gate(&["record", "--dir", &n.dir], decision)
        };
        assert_eq!((code, out.as_str()), (1, ""), "{sub}: {err:?}");
        for part in ["records.log holds 3 records", "covers 1", "RUNBOOK"] {
            assert!(err.contains(part), "{sub}: no {part:?} in {err:?}");
        }
        assert_eq!(files(sub), before, "{sub}: something was moved");
    }
}

/// What becomes of an event given while the work ledger takes none. Damage the opening meets keeps it in the outbox. A refusal for
/// more than one record without a checkpoint gives it back to the caller, who is told why, unless older events wait: then it waits
/// behind them. Either way the caller knows which, and nothing that waited is lost.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c12d_an_event_the_ledger_does_not_take_is_kept_or_given_back_with_the_reason() {
    type Change = fn(&[&str], &[&str]) -> (String, String);
    let damage: [(&str, bool, Change); 5] = [
        ("a checkpoint line of no sense", true, |r, c| {
            (r.concat(), format!("{}zz\n", c[0]))
        }),
        ("a record line of no sense", true, |r, c| {
            (format!("{}zz\n{}", r[0], r[2]), c.concat())
        }),
        ("a record left out", true, |r, c| {
            (format!("{}{}", r[0], r[2]), c.concat())
        }),
        ("two whole records too many", false, |r, c| {
            (r.concat(), c[0].to_string())
        }),
        ("a whole and a cut record too many", false, |r, c| {
            let all = r.concat();
            (all[..all.len() - 9].to_string(), c[0].to_string())
        }),
    ];
    for (what, kept, change) in damage {
        for older in [0, 1] {
            let n = node();
            let tok = n.token(2, "bob", &["red_commit"]);
            for c in ["1", "2", "3"] {
                assert_eq!(record(&n, &tok, &red(&c.repeat(40))).0, 0);
            }
            let l = Path::new(&n.dir).join("work");
            if older == 1 {
                let _other_writer = entropa_ledger::FileStore::open(&l).unwrap();
                assert_eq!(record(&n, &tok, &red(&"5".repeat(40))).0, 3);
            }
            let read = |f: &str| std::fs::read_to_string(l.join(f)).unwrap();
            let (records, checkpoints) = (read("records.log"), read("checkpoints.log"));
            let lines = |s: &'_ str| -> Vec<String> {
                s.split_inclusive('\n').map(str::to_string).collect()
            };
            let (r, c) = (lines(&records), lines(&checkpoints));
            let r: Vec<&str> = r.iter().map(String::as_str).collect();
            let c: Vec<&str> = c.iter().map(String::as_str).collect();
            let (r, c) = change(&r, &c);
            std::fs::write(l.join("records.log"), r).unwrap();
            std::fs::write(l.join("checkpoints.log"), c).unwrap();

            let (code, out, err) = record(&n, &tok, &red(&"4".repeat(40)));
            let what = format!("{what}, {older} waiting: {err:?}");
            let waits = kept || older == 1;
            assert_eq!(
                (code, out.as_str()),
                (if waits { 3 } else { 1 }, ""),
                "{what}"
            );
            assert_eq!(
                entropa_gate::work::outbox_pending(Path::new(&n.dir)),
                older + usize::from(waits),
                "{what}"
            );
            let reason = if waits {
                "queued"
            } else {
                "docs/RUNBOOK-FAILURES.md"
            };
            assert!(err.contains(reason), "{what}");

            // the files as they were: what waited goes in, and an event given back is taken when it is given again
            std::fs::write(l.join("records.log"), &records).unwrap();
            std::fs::write(l.join("checkpoints.log"), &checkpoints).unwrap();
            let again = if waits { "6" } else { "4" };
            assert_eq!(record(&n, &tok, &red(&again.repeat(40))).0, 0, "{what}");
            assert_eq!(
                entropa_gate::work::outbox_pending(Path::new(&n.dir)),
                0,
                "{what}"
            );
            let all = format!("{:?}", entropa_gate::work::read_work(Path::new(&n.dir)));
            assert_eq!(all.matches(&"4".repeat(40)).count(), 1, "{what}: {all}");
        }
    }
}

/// Makes the node's queue one that cannot be looked into, in every way there is, and calls `look` each time.
// Unix only: file modes and a link
#[cfg(unix)]
fn closed_queues(n: &Node, look: &dyn Fn(&str)) {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &Path, m| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    };
    let out = n.root.join("node/outbox");
    let new = |p: PathBuf| {
        std::fs::create_dir(&p).unwrap();
        mode(&p, 0o700);
        p
    };
    new(out.clone());
    std::fs::write(out.join("00000001.json"), "{}").unwrap();
    mode(&out, 0o000);
    look("it cannot be opened");
    mode(&out, 0o700);
    let stuck = new(out.join("stuck"));
    mode(&stuck, 0o000);
    look("what is stuck cannot be opened");
    mode(&stuck, 0o700);
    std::fs::rename(&stuck, n.root.join("stuck-aside")).unwrap();
    std::fs::write(&stuck, "x").unwrap();
    look("what is stuck is a file");
    std::fs::rename(&stuck, n.root.join("stuck-file")).unwrap();
    let below = new(out.join("new"));
    std::fs::write(below.join("00000002.json"), "{}").unwrap();
    look("a folder in it");
    std::fs::rename(&out, n.root.join("outbox-aside")).unwrap();
    std::os::unix::fs::symlink(n.root.join("outbox-aside"), &out).unwrap();
    look("a link");
    std::fs::rename(&out, n.root.join("link-aside")).unwrap();
    std::fs::write(&out, "x").unwrap();
    look("a file");
    std::fs::rename(&out, n.root.join("file-aside")).unwrap();
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c12_status_never_says_nothing_waits_where_it_could_not_look() {
    let n = node();
    let status = |dir: &str| gate(&["work", "status", "--dir", dir], "");
    let none = (0, "pending=0 stuck=0\n".to_string(), String::new());
    assert_eq!(status(&n.dir), none, "no outbox yet");
    closed_queues(&n, &|what| {
        let (rc, out, err) = status(&n.dir);
        assert_eq!((rc, out.as_str()), (1, ""), "{what}: {err}");
        assert!(err.contains("outbox"), "{what}: {err}");
        assert!(!err.contains(&n.dir), "{what}: a path is echoed: {err}");
    });
    assert_eq!(status(&n.dir), none, "no outbox again");
    let (rc, out, _) = status(&n.p("nowhere"));
    assert_eq!((rc, out.as_str()), (1, ""), "a node that is not there");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c13_replay_never_says_nothing_was_waiting_where_it_could_not_look() {
    let n = node();
    closed_queues(&n, &|what| {
        let (rc, out, err) = gate(&["work", "replay", "--dir", &n.dir], "");
        assert_eq!((rc, out.as_str()), (1, ""), "{what}: {err}");
        assert!(err.contains("outbox"), "{what}: {err}");
        assert!(!err.contains(&n.dir), "{what}: a path is echoed: {err}");
    });
    let (rc, out, _) = gate(&["work", "replay", "--dir", &n.dir], "");
    assert_eq!((rc, out.as_str()), (0, "appended 0\n"), "no outbox at all");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c14_a_record_does_not_go_ahead_of_events_it_cannot_see() {
    use std::os::unix::fs::PermissionsExt;
    let n = node();
    let tok = n.token(1, "bob", &["red_commit"]);
    let out = n.root.join("node/outbox");
    let mode = |m| std::fs::set_permissions(&out, std::fs::Permissions::from_mode(m)).unwrap();
    assert_eq!(record(&n, &tok, &red(C1)).0, 0);
    let was = ledger_files_read_only(&n.root.join("node/work"));
    let queued = record(&n, &tok, &red(C2));
    ledger_files_restore(was);
    assert_eq!(queued.0, 3, "{}", queued.2);
    let third = red(&C1.replace('1', "3"));
    let refused = |what: &str| {
        let (rc, said, err) = record(&n, &tok, &third);
        assert_eq!((rc, said.as_str()), (1, ""), "{what}: {err}");
        assert!(err.contains("not recorded"), "{what}: {err}");
        assert!(!err.contains(&n.dir), "{what}: a path is echoed: {err}");
        assert!(verify(&n.dir).1.starts_with("OK records=1 "), "{what}");
    };
    for m in [0o000, 0o300, 0o100] {
        mode(m);
        refused(&format!("mode {m:o}"));
    }
    mode(0o700);
    let aside = n.root.join("outbox-aside");
    std::fs::rename(&out, &aside).unwrap();
    std::fs::write(&out, "x").unwrap();
    refused("a file");
    std::fs::rename(&out, n.root.join("file-aside")).unwrap();
    std::os::unix::fs::symlink(&aside, &out).unwrap();
    refused("a link");
    std::fs::rename(&out, n.root.join("link-aside")).unwrap();
    std::fs::rename(&aside, &out).unwrap();
    // it can be opened again: the older event goes first, and only then this one
    let (rc, said, err) = record(&n, &tok, &third);
    assert_eq!(rc, 0, "{err}");
    assert!(said.contains(r#""index":2,"#), "{said}");
    assert_eq!(err, "");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c15_a_folder_in_the_queue_does_not_stop_a_record_and_is_named() {
    let n = node();
    let tok = n.token(1, "bob", &["red_commit"]);
    assert_eq!(record(&n, &tok, &red(C1)).0, 0);
    let was = ledger_files_read_only(&n.root.join("node/work"));
    let queued = record(&n, &tok, &red(C2));
    ledger_files_restore(was);
    assert_eq!(queued.0, 3, "{}", queued.2);
    let d = n.root.join("node/outbox/a\nb");
    std::fs::create_dir(&d).unwrap();
    std::fs::write(d.join("00000009.json"), "{}").unwrap();
    // replay records what waits beside the folder, and still ends with an error
    let (rc, out, err) = gate(&["work", "replay", "--dir", &n.dir], "");
    assert_eq!((rc, out.as_str()), (1, "appended 1\n"), "{err}");
    let named = |err: &str| err.lines().count() == 1 && err.contains(r"no replay looks into: a\nb");
    assert!(named(&err), "{err}");
    let (rc, out, err) = record(&n, &tok, &red(&C1.replace('1', "3")));
    assert_eq!(rc, 0, "{err}");
    assert!(out.contains(r#""index":2,"#), "{out}");
    assert!(named(&err), "{err}");
    let (rc, _, err) = gate(&["work", "status", "--dir", &n.dir], "");
    assert!(rc == 1 && named(&err), "{err}");
}

/// Leaves one event waiting for each of `commits`, in that order.
// Unix only: file modes
#[cfg(unix)]
fn leave_waiting(n: &Node, tok: &str, commits: &[&str]) {
    let was = ledger_files_read_only(&n.root.join("node/work"));
    let rc: Vec<i32> = commits.iter().map(|c| record(n, tok, &red(c)).0).collect();
    ledger_files_restore(was);
    assert_eq!(rc, vec![3; commits.len()]);
}
/// The names in `d`, sorted.
#[cfg(unix)]
fn names_in(d: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(d)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}
/// The first digit of each recorded commit, in the ledger's order.
#[cfg(unix)]
fn recorded(n: &Node) -> String {
    let w = entropa_gate::work::read_work(Path::new(&n.dir)).unwrap();
    w.iter()
        .map(|(_, m)| m.commit.as_ref().unwrap().chars().next().unwrap())
        .collect()
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c16_no_event_waits_ahead_of_one_that_has_the_highest_number() {
    let c = ["1", "2", "3"].map(|d| d.repeat(40));
    for highest in [
        "18446744073709551615.json",
        "18446744073709551616.json",
        "99999999999999999999999999.json",
    ] {
        let n = node();
        let tok = n.token(1, "bob", &["red_commit"]);
        assert_eq!(record(&n, &tok, &red(&c[0])).0, 0);
        leave_waiting(&n, &tok, &[&c[1]]);
        let out = n.root.join("node/outbox");
        std::fs::rename(out.join("00000001.json"), out.join(highest)).unwrap();
        let was = ledger_files_read_only(&n.root.join("node/work"));
        let (rc, said, err) = record(&n, &tok, &red(&c[2]));
        ledger_files_restore(was);
        assert_eq!((rc, said.as_str()), (1, ""), "{highest}: {err}");
        assert!(err.contains("not recorded"), "{highest}: {err}");
        assert!(err.contains(highest), "{highest}: {err}");
        assert_eq!(names_in(&out), [highest, "done"], "something was left");
        // with the ledger open again the one that waits goes first
        let (rc, _, err) = record(&n, &tok, &red(&c[2]));
        assert_eq!(rc, 0, "{highest}: {err}");
        assert_eq!(recorded(&n), "123", "{highest}");
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c17_a_file_that_no_replay_reads_is_named_and_stops_nothing() {
    let c = ["1", "2", "3", "4"].map(|d| d.repeat(40));
    for name in [
        "00000002.JSON",
        "00000002.json.tmp",
        "00000002.json ",
        "00000002",
        ".writing",
        // no number, so no place in the order
        "a.json",
        "-4.json",
        "+5.json",
        "2 .json",
        ".00000002.json",
        ".json",
    ] {
        let n = node();
        let tok = n.token(1, "bob", &["red_commit"]);
        assert_eq!(record(&n, &tok, &red(&c[0])).0, 0);
        leave_waiting(&n, &tok, &[&c[1], &c[2]]);
        let out = n.root.join("node/outbox");
        std::fs::rename(out.join("00000002.json"), out.join(name)).unwrap();
        let named = |err: &str| {
            err.lines().count() == 1 && err.contains(&format!("no replay looks into: {name}"))
        };
        let (rc, said, err) = gate(&["work", "status", "--dir", &n.dir], "");
        assert!(rc == 1 && said.is_empty() && named(&err), "{name}: {err}");
        let (rc, said, err) = gate(&["work", "replay", "--dir", &n.dir], "");
        assert_eq!((rc, said.as_str()), (1, "appended 1\n"), "{name}: {err}");
        assert!(named(&err), "{name}: {err}");
        let (rc, _, err) = record(&n, &tok, &red(&c[3]));
        assert!(rc == 0 && named(&err), "{name}: {err}");
        assert_eq!(recorded(&n), "124", "{name}");
        assert!(out.join(name).is_file(), "{name} was moved");
    }
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c18_an_entry_a_stopped_command_left_unfinished_is_counted_when_it_is_old() {
    let n = node();
    let out = n.root.join("node/outbox");
    std::fs::create_dir(&out).unwrap();
    std::fs::set_permissions(&out, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let status = || gate(&["work", "status", "--dir", &n.dir], "");
    let write = |name: &str, minutes: u64| {
        let f = std::fs::File::create(out.join(name)).unwrap();
        f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(minutes * 60))
            .unwrap();
    };
    // it may still be being written
    write(".writing-1-0-1", 0);
    write(".writing-2-0-1", 55);
    let none = (0, "pending=0 stuck=0\n".to_string(), String::new());
    assert_eq!(status(), none);
    write(".writing-3-0-1", 65);
    write(".writing-4-0-1", 60 * 24 * 400);
    let (rc, said, err) = status();
    assert_eq!((rc, err.as_str()), (0, ""));
    assert_eq!(said, "pending=0 stuck=0\nunfinished 2\n");
    let (rc, said, err) = gate(&["work", "replay", "--dir", &n.dir], "");
    assert_eq!((rc, said.as_str(), err.as_str()), (0, "appended 0\n", ""));
    assert_eq!(names_in(&out).len(), 4, "something was taken away");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c19_waiting_events_go_in_the_order_of_their_numbers() {
    let c = ["1", "2", "3", "4", "5"].map(|d| d.repeat(40));
    let n = node();
    let tok = n.token(1, "bob", &["red_commit"]);
    assert_eq!(record(&n, &tok, &red(&c[0])).0, 0);
    leave_waiting(&n, &tok, &[&c[1], &c[2]]);
    let out = n.root.join("node/outbox");
    let named = |from: &str, to: &str| std::fs::rename(out.join(from), out.join(to)).unwrap();
    named("00000001.json", "9999998.json");
    named("00000002.json", "99999999.json");
    // the next number is the first one with nine digits
    leave_waiting(&n, &tok, &[&c[3]]);
    assert!(out.join("100000000.json").is_file());
    assert_eq!(record(&n, &tok, &red(&c[4])).0, 0);
    assert_eq!(recorded(&n), "12345");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c20_no_event_waits_under_a_number_that_was_used_when_the_used_ones_cannot_be_read() {
    use std::os::unix::fs::PermissionsExt;
    let c = ["1", "2", "3"].map(|d| d.repeat(40));
    let n = node();
    let tok = n.token(1, "bob", &["red_commit"]);
    assert_eq!(record(&n, &tok, &red(&c[0])).0, 0);
    leave_waiting(&n, &tok, &[&c[1]]);
    assert_eq!(gate(&["work", "replay", "--dir", &n.dir], "").0, 0);
    let out = n.root.join("node/outbox");
    let done = out.join("done");
    let mode = |m| std::fs::set_permissions(&done, std::fs::Permissions::from_mode(m)).unwrap();
    assert_eq!(names_in(&done), ["00000001.json"]);
    for m in [0o000, 0o100, 0o300] {
        let was = ledger_files_read_only(&n.root.join("node/work"));
        mode(m);
        let (rc, said, err) = record(&n, &tok, &red(&c[2]));
        mode(0o700);
        ledger_files_restore(was);
        assert_eq!((rc, said.as_str()), (1, ""), "{m:o}: {err}");
        assert!(err.contains("not recorded"), "{m:o}: {err}");
        assert!(!err.contains(&n.dir), "{m:o}: a path is echoed: {err}");
        assert_eq!(names_in(&out), ["done"], "{m:o}: something was left");
    }
    leave_waiting(&n, &tok, &[&c[2]]);
    assert_eq!(names_in(&out), ["00000002.json", "done"]);
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn c21_an_entry_that_leaves_the_queue_replaces_nothing() {
    let c = ["1", "2"].map(|d| d.repeat(40));
    let n = node();
    let tok = n.token(1, "bob", &["red_commit"]);
    assert_eq!(record(&n, &tok, &red(&c[0])).0, 0);
    leave_waiting(&n, &tok, &[&c[1]]);
    let out = n.root.join("node/outbox");
    let event = std::fs::read(out.join("00000001.json")).unwrap();
    std::fs::write(out.join("00000002.json"), "not an event").unwrap();
    std::fs::create_dir(out.join("stuck")).unwrap();
    for d in ["done", "stuck"] {
        for n in ["00000001.json", "00000002.json"] {
            std::fs::write(out.join(d).join(n), "older").unwrap();
        }
    }
    let (rc, said, err) = gate(&["work", "replay", "--dir", &n.dir], "");
    assert_eq!((rc, said.as_str()), (0, "appended 1\n"), "{err}");
    assert_eq!(recorded(&n), "12");
    assert_eq!(names_in(&out), ["done", "stuck"]);
    for (d, new) in [("done", event), ("stuck", b"not an event".to_vec())] {
        let mut held: Vec<Vec<u8>> = names_in(&out.join(d))
            .iter()
            .map(|n| std::fs::read(out.join(d).join(n)).unwrap())
            .collect();
        assert_eq!(held.len(), 3, "{d}: one replaced another");
        held.retain(|h| h != b"older");
        assert_eq!(held, [new], "{d}");
    }
    // a second replay finds nothing to do, and the next number is a new one
    let (rc, said, _) = gate(&["work", "replay", "--dir", &n.dir], "");
    assert_eq!((rc, said.as_str()), (0, "appended 0\n"));
    leave_waiting(&n, &tok, &["3333333333333333333333333333333333333333"]);
    assert_eq!(names_in(&out), ["00000003.json", "done", "stuck"]);
}

// Unix only: makes a node key, and key files are refused off Unix; and a second name of a file
#[cfg(unix)]
#[test]
fn c22_a_move_out_of_the_queue_that_was_stopped_half_way_is_finished() {
    let c = ["1", "2"].map(|d| d.repeat(40));
    let n = node();
    let tok = n.token(1, "bob", &["red_commit"]);
    assert_eq!(record(&n, &tok, &red(&c[0])).0, 0);
    leave_waiting(&n, &tok, &[&c[1]]);
    let out = n.root.join("node/outbox");
    let entry = "00000001.json";
    assert_eq!(gate(&["work", "replay", "--dir", &n.dir], "").0, 0);
    std::fs::hard_link(out.join("done").join(entry), out.join(entry)).unwrap();
    // an empty folder under an entry's name goes to where the malformed ones are, twice
    for held in [vec!["7.json"], vec!["7.json", "7.json.1"]] {
        std::fs::create_dir(out.join("7.json")).unwrap();
        let (rc, said, err) = gate(&["work", "replay", "--dir", &n.dir], "");
        assert_eq!((rc, said.as_str()), (0, "appended 0\n"), "{err}");
        assert_eq!(names_in(&out), ["done", "stuck"]);
        assert_eq!(names_in(&out.join("done")), [entry]);
        assert_eq!(names_in(&out.join("stuck")), held);
    }
}
