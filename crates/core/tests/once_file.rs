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

#[test]
fn o4_each_reason_why_no_report_file_can_be_made_has_its_own_sentence() {
    let p = path("o4");
    std::fs::write(&p, "kept").unwrap();
    let e = OnceFile::create(&p).unwrap_err();
    assert!(e.contains("already exists"), "{e}");
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "kept");
    let e = OnceFile::create(&p.with_file_name("absent").join("r.json")).unwrap_err();
    assert!(e.contains("directory of the report does not exist"), "{e}");
    // a name longer than any file system takes: none of the reasons with a sentence of their own
    #[cfg(unix)]
    assert_eq!(
        OnceFile::create(&p.with_file_name("r".repeat(5000))).unwrap_err(),
        "the report file cannot be created; nothing was run"
    );
}

// Unix only: making a link needs a right of its own on Windows
#[cfg(unix)]
#[test]
fn o5_a_link_at_the_report_path_is_named_as_one_wherever_it_leads() {
    let p = path("o5");
    let other = p.with_file_name("elsewhere");
    let _ = std::fs::remove_file(&other);
    std::os::unix::fs::symlink(&other, &p).unwrap();
    for there in [false, true] {
        let e = OnceFile::create(&p).unwrap_err();
        assert!(e.contains("there is a link"), "{e}");
        assert_eq!(other.exists(), there, "a file was made at the other end");
        std::fs::write(&other, "kept").unwrap();
    }
    assert_eq!(std::fs::read_to_string(&other).unwrap(), "kept");
}

#[test]
fn o6_something_that_cannot_be_read_at_the_path_is_not_said_to_be_gone() {
    let p = path("o6");
    let _ = std::fs::remove_dir(&p);
    let f = OnceFile::create(&p).unwrap();
    std::fs::remove_file(&p).unwrap();
    std::fs::create_dir(&p).unwrap();
    let e = f.finish("{}").unwrap_err();
    assert!(e.contains("another file"), "{e}");
    assert!(p.is_dir(), "left alone");
    std::fs::remove_dir(&p).unwrap();
}

#[test]
fn o7_only_the_file_of_this_run_is_taken_away() {
    let p = path("o7");
    OnceFile::create(&p).unwrap().discard();
    assert!(!p.exists(), "its own file is still there");
    let f = OnceFile::create(&p).unwrap();
    std::fs::write(&p, "other").unwrap();
    f.discard();
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "other");
}

/// Not a test of its own: `o8` runs it in a process that may not write anything into a file.
#[test]
#[ignore = "started by o8"]
fn nothing_written_child() {
    let p = std::env::var("ONCE_FILE_AT").unwrap();
    let e = OnceFile::create(p.as_ref()).unwrap_err();
    assert_eq!(e, "the report file cannot be written; nothing was run");
}

// Unix only: the shell's limit on the size of a written file, here an error of the write and not the end of the process
#[cfg(unix)]
#[test]
fn o8_a_first_text_that_cannot_be_written_starts_no_run_and_leaves_no_file() {
    let p = path("o8");
    let me = std::env::current_exe().unwrap();
    let out = std::process::Command::new("sh")
        .args([
            "-c",
            "export LLVM_PROFILE_FILE=/dev/null; trap '' XFSZ; ulimit -f 0; exec \"$0\" --exact nothing_written_child --ignored",
        ])
        .arg(me)
        .env("ONCE_FILE_AT", &p)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(said.contains("1 passed"), "{said}");
    assert!(!p.exists(), "a file without a use is left");
}
