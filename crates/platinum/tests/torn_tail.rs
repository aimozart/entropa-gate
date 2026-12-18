//! The node says so, in one line on stderr, when it repaired a ledger line that a crash or a full disk cut off. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

// Unix only: makes or loads a key file, and key files are refused off Unix (no owner-only access check there yet)
#[cfg(unix)]
#[test]
fn t1_log_after_a_cut_record_line_works_and_prints_one_line_about_the_repair() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    const REQ: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic question","output":"SELECT 1","run_id":"run-torn-1","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":1,"output_tokens":4,"cost_micro_usd":9}"#;
    let exe = env!("CARGO_BIN_EXE_entropa-platinum");
    let d = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("torn-tail-t1-{}", std::process::id()));
    let ds = d.to_str().unwrap();
    let log = || {
        let mut c = Command::new(exe)
            .args(["log", ds])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(REQ.as_bytes()).unwrap();
        c.wait_with_output().unwrap()
    };
    assert!(Command::new(exe)
        .args(["init", ds])
        .status()
        .unwrap()
        .success());
    assert!(log().status.success());
    std::fs::OpenOptions::new()
        .append(true)
        .open(d.join("ledger").join("records.log"))
        .unwrap()
        .write_all(b"0102")
        .unwrap();
    let o = log();
    let err = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(o.status.success(), "the log after a cut line failed: {err}");
    assert!(
        String::from_utf8_lossy(&o.stdout).contains(r#""index":1"#),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
    let lines: Vec<&str> = err.lines().filter(|l| l.contains("partial")).collect();
    assert_eq!(lines.len(), 1, "{err}");
    assert!(
        lines[0].contains("records.log") && lines[0].contains("records.log.partial-1"),
        "{}",
        lines[0]
    );
    // the next log has nothing to repair and says nothing about it
    let o = log();
    assert!(o.status.success() && !String::from_utf8_lossy(&o.stderr).contains("partial"));
}

/// Off Unix there is no owner-only access check yet, so init refuses with the documented message and no key file exists afterwards
/// (fail closed). It runs only off Unix (the Windows job); on Linux and macOS it is compiled out.
// Runs off Unix: it checks that init refuses there and makes no key
#[cfg(not(unix))]
#[test]
fn off_unix_init_refuses_and_leaves_no_key_file() {
    let d = std::env::temp_dir().join(format!("torn-tail-off-unix-{}", std::process::id()));
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-platinum"))
        .args(["init", d.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!o.status.success(), "init was not refused off Unix");
    let e = String::from_utf8_lossy(&o.stderr);
    assert!(
        e.contains("key files are not supported on this platform yet"),
        "{e}"
    );
    for k in ["decisions.key", "evidence.key", "platinum.key"] {
        assert!(!d.join(k).exists(), "{k} was written off Unix");
    }
}
