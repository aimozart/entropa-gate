//! The report file of a run that happens once: what it holds when the end goes wrong.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::once_file::OnceFile;
use std::path::PathBuf;

fn path(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("once-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let p = d.join("report.json");
    let _ = std::fs::remove_file(&p);
    p
}

#[test]
fn o1_the_finished_report_is_exactly_the_text_whatever_its_length() {
    let p = path("o1");
    for n in [0, 1, 11, 12, 13, 14, 150, 5000] {
        let report = "{x}\n".repeat(n).chars().take(n).collect::<String>();
        OnceFile::create(&p).unwrap().finish(&report).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), report, "{n}");
        std::fs::remove_file(&p).unwrap();
    }
}

#[test]
fn o2_a_report_file_that_was_removed_during_the_run_is_said_to_be_gone() {
    let p = path("o2");
    let f = OnceFile::create(&p).unwrap();
    std::fs::remove_file(&p).unwrap();
    let e = f.finish("{}").unwrap_err();
    assert!(e.contains("gone") && !e.contains("another file"), "{e}");
    assert!(!p.exists(), "nothing is made in its place");
    // a different file at the path is still named as that, and kept
    let f = OnceFile::create(&p).unwrap();
    std::fs::write(&p, "other").unwrap();
    let e = f.finish("{}").unwrap_err();
    assert!(e.contains("another file"), "{e}");
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "other");
}

/// Not a test of its own: `o3` runs it in a process that may not write large files.
#[test]
#[ignore = "started by o3"]
fn cut_short_child() {
    let p = std::env::var("ONCE_FILE_AT").unwrap();
    let f = OnceFile::create(p.as_ref()).unwrap();
    let _ = f.finish(&"{\"cases\": 1}\n".repeat(2000));
}

// Unix only: the shell's limit on the size of a written file
#[cfg(unix)]
#[test]
fn o3_a_final_write_that_is_cut_short_still_says_not_a_report() {
    let p = path("o3");
    let me = std::env::current_exe().unwrap();
    std::process::Command::new("sh")
        .args([
            "-c",
            "export LLVM_PROFILE_FILE=/dev/null; ulimit -c 0; ulimit -f 4; exec \"$0\" --exact cut_short_child --ignored",
        ])
        .arg(me)
        .env("ONCE_FILE_AT", &p)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    let left = std::fs::read_to_string(&p).unwrap();
    assert!(left.len() < 26_000, "the write was not cut short");
    let start: String = left.chars().take(40).collect();
    assert!(left.starts_with("NOT A REPORT"), "{start:?}");
}
