//! An anchor export that stops half way (a full disk, a killed process) leaves nothing under the anchor's name, so the
//! same export can be run again. Unix only: the stop is made with the shell's file size limit.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Command;

#[cfg(unix)]
const GATE: &str = env!("CARGO_BIN_EXE_entropa-gate");

#[cfg(unix)]
fn ledger(tag: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("anchor-partial-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("ledger")).unwrap();
    let k = d.join("platinum.key");
    std::fs::write(&k, format!("{}\n", "05".repeat(32))).unwrap();
    std::fs::set_permissions(&k, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    let req = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic q","output":"SELECT 1","run_id":"run-1","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":1,"output_tokens":4,"cost_micro_usd":9,"ts":1700000001}"#;
    entropa_gate::node::record(&d, req).unwrap();
    d
}

/// `anchor export --signed` under `limit`, a shell prefix.
#[cfg(unix)]
fn export(limit: &str, dir: &Path, out: &Path) -> std::process::Output {
    Command::new("sh")
        .arg("-c")
        .arg(format!(r#"{limit} exec "$@""#))
        .arg("sh")
        .arg(GATE)
        .args(["anchor", "export", "--signed", "--dir"])
        .arg(dir)
        .arg("--out")
        .arg(out)
        .output()
        .unwrap()
}

#[cfg(unix)]
fn runs_again(dir: &Path, out: &Path) {
    assert!(!out.exists(), "a cut file holds the anchor's name");
    let again = export("", dir, out);
    assert!(again.status.success(), "{again:?}");
    let text = std::fs::read_to_string(out).unwrap();
    assert!(entropa_witness::anchor_file::decode_anchor(&text).is_ok());
}

// Unix only: loads the node key, and the export runs through sh
#[cfg(unix)]
#[test]
fn ap1_an_export_killed_while_writing_can_be_run_again() {
    let d = ledger("ap1");
    let out = d.join("anchor.json");
    let cut = export("export LLVM_PROFILE_FILE=/dev/null; ulimit -f 1;", &d, &out);
    assert!(!cut.status.success(), "control: the write was cut");
    runs_again(&d, &out);
}

// Unix only: loads the node key, and the export runs through sh
#[cfg(unix)]
#[test]
fn ap2_an_export_that_fails_to_write_leaves_no_file_behind() {
    let d = ledger("ap2");
    let out = d.join("anchor.json");
    let cut = export(
        r#"export LLVM_PROFILE_FILE=/dev/null; trap "" XFSZ; ulimit -f 1;"#,
        &d,
        &out,
    );
    assert_eq!(cut.status.code(), Some(1), "control: the write failed");
    runs_again(&d, &out);
}

// Unix only: loads the node key, and the export runs through sh
#[cfg(unix)]
#[test]
fn ap3_a_name_near_the_file_system_limit_is_still_written() {
    let d = ledger("ap3");
    let out = d.join("a".repeat(250));
    let got = export("", &d, &out);
    assert!(got.status.success(), "{got:?}");
    let text = std::fs::read_to_string(&out).unwrap();
    assert!(entropa_witness::anchor_file::decode_anchor(&text).is_ok());
}

// Unix only: loads the node key, and the export runs through sh
#[cfg(unix)]
#[test]
fn ap4_names_of_240_and_255_bytes_are_still_written() {
    let d = ledger("ap4");
    for len in [240, 255] {
        let out = d.join("b".repeat(len));
        let got = export("", &d, &out);
        assert!(got.status.success(), "{len}: {got:?}");
        assert!(out.is_file(), "{len}");
    }
}
