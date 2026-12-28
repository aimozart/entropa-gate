//! Checkpoint v3 through the real command line: `entropa-gate check`, `verify` and `anchor export` on a planted ledger whose
//! newest checkpoint is v3 (it signs the ledger's log id and role, named by the header `ledger.id`).
//! Keys are fixed synthetic test seeds (a repeated byte). Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::anchor::{sign_v3, CheckpointV2};
use entropa_core::merkle;
use entropa_core::Probe;
use entropa_gate::{cli, node};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const LOG: [u8; 32] = [0x5a; 32];
const ROLE: &str = "decisions";

fn req(tag: &str, n: u32) -> String {
    format!(
        r#"{{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic question {tag} {n}","output":"SELECT {tag} {n}","run_id":"run-{tag}-{n}","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":{n},"output_tokens":4,"cost_micro_usd":9,"ts":{}}}"#,
        1_700_000_000 + n
    )
}
fn fresh(root: &Path, name: &str, seed_byte: u8) -> PathBuf {
    let d = root.join(name);
    std::fs::create_dir_all(d.join("ledger")).unwrap();
    let k = d.join("platinum.key");
    std::fs::write(&k, format!("{}\n", format!("{seed_byte:02x}").repeat(32))).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&k, std::fs::Permissions::from_mode(0o600)).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    d
}
fn run(args: &[&str]) -> (i32, String, String) {
    let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = cli::run(&a, &mut std::io::empty(), &mut out, &mut err);
    (
        code,
        String::from_utf8_lossy(&out).into(),
        String::from_utf8_lossy(&err).into(),
    )
}
fn check(d: &Path) -> (i32, String, String) {
    run(&["check", "--dir", d.to_str().unwrap()])
}
fn verdict(r: &(i32, String, String)) -> String {
    r.1.lines().next().unwrap_or("").to_string()
}
fn lines(p: &Path) -> Vec<String> {
    std::fs::read_to_string(p)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect()
}
fn header(log: &[u8; 32], role: &str) -> String {
    format!(
        r#"{{"log_id":"{}","role":"{role}","format":3}}"#,
        hex::encode(log)
    )
}
/// A ledger of 4 records written by the gate (v2 checkpoints), then one v3 checkpoint that continues the chain at the same size,
/// and the header that names it.
fn v3_ledger(root: &Path, name: &str) -> PathBuf {
    let d = fresh(root, name, 7);
    for i in 1..=4 {
        node::record(&d, &req("v3", i)).unwrap();
    }
    let cpf = d.join("ledger/checkpoints.log");
    let cps = lines(&cpf);
    let last: CheckpointV2 = serde_json::from_str(cps.last().unwrap()).unwrap();
    let p = Probe::from_signing_key_hex(&"07".repeat(32)).unwrap();
    let leaves: Vec<_> = lines(&d.join("ledger/records.log"))
        .iter()
        .map(|l| merkle::leaf_hash(&hex::decode(l).unwrap()))
        .collect();
    let root_hash = merkle::root(&leaves).unwrap();
    assert_eq!(
        root_hash, last.root,
        "fixture: the last v2 checkpoint covers every record"
    );
    let v3 = sign_v3(
        &p,
        &LOG,
        ROLE,
        last.counter + 1,
        &last.chain_digest(),
        &root_hash,
        last.size,
        last.timestamp + 1,
    )
    .unwrap();
    let mut text = std::fs::read_to_string(&cpf).unwrap();
    text.push_str(&serde_json::to_string(&v3).unwrap());
    text.push('\n');
    std::fs::write(&cpf, text).unwrap();
    std::fs::write(d.join("ledger/ledger.id"), header(&LOG, ROLE)).unwrap();
    d
}

// Unix only: makes or loads a key file, and key files are refused off Unix (no owner-only access check there yet)
#[cfg(unix)]
#[test]
fn g1_check_reads_a_ledger_ending_in_a_v3_checkpoint_and_names_the_format() {
    let t = tempfile::tempdir().unwrap();
    let d = v3_ledger(t.path(), "a");
    let r = check(&d);
    assert_eq!(
        (r.0, verdict(&r)),
        (0, "verdict: ok_unanchored".to_string()),
        "{r:?}"
    );
    assert_eq!(
        r.1.lines().nth(1).unwrap(),
        "records=4 checkpoints=5 anchors=0 format=v2+v3"
    );
}

// Unix only: makes or loads a key file, and key files are refused off Unix (no owner-only access check there yet)
#[cfg(unix)]
#[test]
fn g2_an_edited_or_missing_header_is_a_format_error_for_check_and_a_refusal_for_verify() {
    let t = tempfile::tempdir().unwrap();
    let d = v3_ledger(t.path(), "a");
    assert_eq!(check(&d).0, 0, "a sound v3 ledger is ok");
    let hp = d.join("ledger/ledger.id");
    for (what, h) in [
        ("another log id", Some(header(&[0x6b; 32], ROLE))),
        ("another role", Some(header(&LOG, "evidence"))),
        ("no header", None),
    ] {
        match &h {
            Some(h) => std::fs::write(&hp, h).unwrap(),
            None => std::fs::remove_file(&hp).unwrap(),
        }
        let r = check(&d);
        assert_eq!(
            (r.0, verdict(&r)),
            (1, "verdict: format_error".to_string()),
            "{what}: {r:?}"
        );
        let v = run(&["verify", "--dir", d.to_str().unwrap()]);
        assert_ne!(v.0, 0, "{what}: verify refuses: {v:?}");
        std::fs::write(&hp, header(&LOG, ROLE)).unwrap();
    }
}

// Unix only: makes or loads a key file, and key files are refused off Unix (no owner-only access check there yet)
#[cfg(unix)]
#[test]
fn g3_the_old_verify_reads_a_v3_ledger() {
    let t = tempfile::tempdir().unwrap();
    let d = v3_ledger(t.path(), "a");
    let v = run(&["verify", "--dir", d.to_str().unwrap()]);
    assert_eq!(
        (v.0, v.1.trim().to_string()),
        (
            0,
            "OK records=4 checkpoints=5\nUnpinned (no key given)".to_string()
        ),
        "{v:?}"
    );
}

// Unix only: makes or loads a key file, and key files are refused off Unix (no owner-only access check there yet)
#[cfg(unix)]
#[test]
fn g4_anchor_export_refuses_a_v3_ledger_until_the_anchor_format_names_the_ledger() {
    let t = tempfile::tempdir().unwrap();
    let d = v3_ledger(t.path(), "a");
    assert_eq!(check(&d).0, 0, "a sound v3 ledger is ok");
    for signed in [false, true] {
        let f = t.path().join(format!("x{signed}.anchor"));
        let mut a = vec![
            "anchor",
            "export",
            "--dir",
            d.to_str().unwrap(),
            "--out",
            f.to_str().unwrap(),
        ];
        if signed {
            a.push("--signed");
        }
        let e = run(&a);
        assert_eq!(e.0, 1, "signed={signed}: {e:?}");
        assert!(
            e.2.contains("v3"),
            "signed={signed}: the refusal says why: {e:?}"
        );
        assert!(!f.exists(), "signed={signed}: nothing is written");
    }
}

// Unix only: makes or loads a key file, and key files are refused off Unix (no owner-only access check there yet)
#[cfg(unix)]
#[test]
fn g5_the_gate_refuses_to_append_a_v2_checkpoint_after_a_v3_one() {
    let t = tempfile::tempdir().unwrap();
    let d = v3_ledger(t.path(), "a");
    assert_eq!(check(&d).0, 0, "a sound v3 ledger is ok");
    let before = std::fs::read(d.join("ledger/checkpoints.log")).unwrap();
    assert!(
        node::record(&d, &req("v3", 5)).is_err(),
        "this version writes v2 checkpoints, which may not follow a v3 one"
    );
    assert_eq!(
        std::fs::read(d.join("ledger/checkpoints.log")).unwrap(),
        before,
        "no checkpoint was written"
    );
    assert_eq!(check(&d).0, 0, "the ledger is still sound");
}
