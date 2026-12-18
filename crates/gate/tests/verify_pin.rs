//! `entropa-gate verify` and `entropa-gate explorer` name the log key their verdict rests on: with `--log-key FINGERPRINT`
//! a ledger signed by that key gets `Verified against log key FINGERPRINT` after the existing lines, a ledger signed by
//! another key is refused (exit 1, no OK line, no site written), and a malformed or repeated fingerprint is a usage error
//! (exit 2); without it the existing lines are followed by `Unpinned (no key given)`. `check` is not changed here.
//! Fixed synthetic key seeds and synthetic requests only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_gate::{cli, node};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const SEED: u8 = 0x0d;

fn req(n: u32) -> String {
    format!(
        r#"{{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic question {n}","output":"SELECT {n}","run_id":"run-pin-{n}","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":{n},"output_tokens":4,"cost_micro_usd":9,"ts":{}}}"#,
        1_700_000_000 + n
    )
}
fn node_with(root: &Path, n: u32) -> PathBuf {
    let d = root.join("node");
    std::fs::create_dir_all(d.join("ledger")).unwrap();
    let k = d.join("platinum.key");
    std::fs::write(&k, format!("{}\n", format!("{SEED:02x}").repeat(32))).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&k, std::fs::Permissions::from_mode(0o600)).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    for i in 1..=n {
        node::record(&d, &req(i)).unwrap();
    }
    d
}
fn fp() -> String {
    entropa_approvals::key_id(
        &Probe::from_signing_key_hex(&format!("{SEED:02x}").repeat(32))
            .unwrap()
            .pubkey_hex(),
    )
}
fn wrong() -> String {
    if fp() == "0123456789abcdef" {
        "fedcba9876543210"
    } else {
        "0123456789abcdef"
    }
    .to_string()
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
fn config(root: &Path) -> String {
    let p = root.join("c.toml");
    std::fs::write(
        &p,
        "org_name = \"Example Clinic\"\ntiers = [\"T0\", \"T1\"]\n",
    )
    .unwrap();
    p.to_str().unwrap().to_string()
}

// Unix only: makes or loads a key file, and key files are refused off Unix (no owner-only access check there yet)
#[cfg(unix)]
#[test]
fn vp1_verify_without_a_pin_says_unpinned_after_the_ok_line() {
    let t = tempfile::tempdir().unwrap();
    let d = node_with(t.path(), 3);
    let r = run(&["verify", "--dir", d.to_str().unwrap()]);
    assert_eq!(
        (r.0, r.1.as_str()),
        (0, "OK records=3 checkpoints=3\nUnpinned (no key given)\n"),
        "{}",
        r.2
    );
}

// Unix only: makes or loads a key file, and key files are refused off Unix (no owner-only access check there yet)
#[cfg(unix)]
#[test]
fn vp2_verify_with_the_right_pin_names_the_key() {
    let t = tempfile::tempdir().unwrap();
    let d = node_with(t.path(), 3);
    let r = run(&["verify", "--dir", d.to_str().unwrap(), "--log-key", &fp()]);
    assert_eq!(
        (r.0, r.1),
        (
            0,
            format!(
                "OK records=3 checkpoints=3\nVerified against log key {}\n",
                fp()
            )
        ),
        "{}",
        r.2
    );
}

// Unix only: makes or loads a key file, and key files are refused off Unix (no owner-only access check there yet)
#[cfg(unix)]
#[test]
fn vp3_verify_with_a_wrong_pin_fails_closed() {
    let t = tempfile::tempdir().unwrap();
    let d = node_with(t.path(), 3);
    let r = run(&[
        "verify",
        "--dir",
        d.to_str().unwrap(),
        "--log-key",
        &wrong(),
    ]);
    assert_eq!(r.0, 1, "{r:?}");
    assert!(
        !r.1.contains("OK records") && !r.1.contains("Verified"),
        "{r:?}"
    );
}

// Unix only: makes or loads a key file, and key files are refused off Unix (no owner-only access check there yet)
#[cfg(unix)]
#[test]
fn vp4_a_malformed_or_repeated_pin_is_a_usage_error() {
    let t = tempfile::tempdir().unwrap();
    let d = node_with(t.path(), 1);
    let ds = d.to_str().unwrap();
    let f = fp();
    for bad in [
        vec!["verify", "--dir", ds, "--log-key"],
        vec!["verify", "--dir", ds, "--log-key", &f[..15]],
        vec!["verify", "--dir", ds, "--log-key", "0123456789ABCDEF"],
        vec!["verify", "--dir", ds, "--log-key", "0123456789abcdeg"],
        vec!["verify", "--dir", ds, "--log-key", &f, "--log-key", &f],
    ] {
        let r = run(&bad);
        assert_eq!(r.0, 2, "{bad:?}: {r:?}");
        assert!(r.1.is_empty(), "{bad:?}: {r:?}");
    }
}

// Unix only: makes or loads a key file, and key files are refused off Unix (no owner-only access check there yet)
#[cfg(unix)]
#[test]
fn vp5_explorer_names_the_key_after_its_lines_and_a_wrong_pin_writes_no_site() {
    let t = tempfile::tempdir().unwrap();
    let d = node_with(t.path(), 2);
    let ds = d.to_str().unwrap();
    let c = config(t.path());
    let site = |n: &str| t.path().join(n).to_str().unwrap().to_string();
    let (s1, s2, s3) = (site("s1"), site("s2"), site("s3"));
    let r = run(&["explorer", "--dir", ds, "--config", &c, "--out", &s1]);
    assert_eq!(r.0, 0, "{r:?}");
    assert!(r.1.starts_with("verified: true\n"), "{r:?}");
    assert!(r.1.ends_with("\nUnpinned (no key given)\n"), "{r:?}");
    let r = run(&[
        "explorer",
        "--dir",
        ds,
        "--config",
        &c,
        "--out",
        &s2,
        "--log-key",
        &fp(),
    ]);
    assert_eq!(r.0, 0, "{r:?}");
    assert!(
        r.1.ends_with(&format!("\nVerified against log key {}\n", fp())),
        "{r:?}"
    );
    let r = run(&[
        "explorer",
        "--dir",
        ds,
        "--config",
        &c,
        "--out",
        &s3,
        "--log-key",
        &wrong(),
    ]);
    assert_eq!(r.0, 1, "{r:?}");
    assert!(
        !Path::new(&s3).join("index.html").exists(),
        "a site was written under a wrong pin"
    );
    assert!(!r.1.contains("Verified"), "{r:?}");
}
