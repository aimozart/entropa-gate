//! What the program says to somebody who has just installed or restored a node: its version, and where the key is. A person must
//! never be told to run `init` where a node already lies: that would make a second, empty node. Test keys only; no network.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn gate(args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8(o.stdout).unwrap(),
        String::from_utf8(o.stderr).unwrap(),
    )
}
fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("gate-first-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn fs1_the_version_is_one_line_and_takes_nothing_else() {
    let want = format!("entropa-gate {}\n", env!("CARGO_PKG_VERSION"));
    assert_eq!(gate(&["--version"]), (0, want, String::new()));
    for more in [&["--version", "--dir"][..], &["--version", "--version"]] {
        let (rc, out, err) = gate(more);
        assert_eq!((rc, out.as_str()), (2, ""), "{more:?}");
        assert!(err.starts_with("usage: "), "{err}");
    }
}

// Unix only: init makes a key file, and other platforms accept none yet.
#[cfg(unix)]
#[test]
fn fs2_a_restored_node_in_the_subfolder_is_named_and_init_is_not() {
    let d = dir("restored");
    let node = d.join("node");
    assert_eq!(gate(&["init", "--dir", s(&node)]).0, 0);
    for cmd in ["verify", "status", "check"] {
        let (rc, out, err) = gate(&[cmd, "--dir", s(&d)]);
        assert_ne!(rc, 0, "{cmd}");
        let said = format!("{out}{err}");
        assert!(!said.contains("init"), "{cmd}: {said}");
        assert!(said.contains("subfolder `node`"), "{cmd}: {said}");
        assert!(!said.contains(s(&d)), "{cmd}: a path is echoed: {said}");
    }
    assert!(!d.join("platinum.key").exists() && !d.join("ledger").exists());
}

// Unix only: init makes a key file, and other platforms accept none yet.
#[cfg(unix)]
#[test]
fn fs3_a_ledger_without_its_key_is_not_told_to_run_init() {
    let d = dir("no-key");
    assert_eq!(gate(&["init", "--dir", s(&d)]).0, 0);
    std::fs::rename(d.join("platinum.key"), dir("no-key-aside").join("k")).unwrap();
    let (rc, _, err) = gate(&["verify", "--dir", s(&d)]);
    assert_eq!(rc, 1);
    assert!(!err.contains("init"), "{err}");
    assert!(err.contains("no key file"), "{err}");
}

// Unix only: other platforms refuse a key file before they look for one.
#[cfg(unix)]
#[test]
fn fs4_an_empty_folder_is_still_told_to_run_init() {
    let (rc, _, err) = gate(&["verify", "--dir", s(&dir("empty"))]);
    assert_eq!(rc, 1);
    assert!(err.contains("no key file (run init first)"), "{err}");
}

/// Every name in `d`, whole tree, with what it is and holds and its mode.
#[cfg(unix)]
fn tree(d: &Path) -> Vec<String> {
    use std::os::unix::fs::PermissionsExt;
    let mut out = vec![];
    let mut todo = vec![d.to_path_buf()];
    while let Some(p) = todo.pop() {
        let m = p.symlink_metadata().unwrap();
        let held = m.is_file().then(|| std::fs::read(&p).unwrap());
        out.push(format!("{p:?} {:o} {held:?}", m.permissions().mode()));
        if m.is_dir() {
            todo.extend(std::fs::read_dir(&p).unwrap().map(|e| e.unwrap().path()));
        }
    }
    out.sort();
    out
}

// Unix only: init makes a key file, and other platforms accept none yet.
#[cfg(unix)]
#[test]
fn fs5_init_makes_no_key_beside_what_is_left_of_a_node() {
    use std::os::unix::fs::PermissionsExt;
    let here = "files of a node are here";
    let below = "there is a node in the subfolder `node`";
    for (i, (what, name, folder, says)) in [
        ("a ledger", "ledger", true, here),
        ("a ledger that is a file", "ledger", false, here),
        ("a work ledger", "work", true, here),
        ("an approvals ledger", "approvals", true, here),
        ("events that wait", "outbox", true, here),
        ("a public key", "node.pub", false, here),
        ("a trust file", "work-trust.json", false, here),
        ("a revocation list", "work-revocations.bin", false, here),
        ("its newest time", "work-revocations.newest", false, here),
        (
            "a directory of approvers",
            "approvals-directory.json",
            false,
            here,
        ),
        ("an evidence ledger", "evidence-ledger", true, here),
        ("a council ledger", "council-ledger", true, here),
        ("a restored node", "node/ledger", true, below),
        ("a restored node's key", "node/platinum.key", false, below),
    ]
    .into_iter()
    .enumerate()
    {
        let d = dir(&format!("left-{i}"));
        let p = d.join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        if folder {
            std::fs::create_dir_all(&p).unwrap();
        } else {
            std::fs::write(&p, "x").unwrap();
        }
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        let before = tree(&d);
        let (rc, out, err) = gate(&["init", "--dir", s(&d)]);
        assert_eq!((rc, out.as_str()), (1, ""), "{what}: {err}");
        assert!(err.contains(says), "{what}: {err}");
        assert!(!err.contains("init"), "{what}: {err}");
        assert_eq!(tree(&d), before, "{what}: something was written");
    }
}

// Unix only: init makes a key file, and other platforms accept none yet.
#[cfg(unix)]
#[test]
fn fs6_init_still_works_in_an_empty_folder_beside_foreign_files_and_only_once() {
    let d = dir("foreign");
    std::fs::write(d.join("notes.txt"), "x").unwrap();
    std::fs::create_dir_all(d.join("node")).unwrap();
    std::fs::write(d.join("node/index.js"), "x").unwrap();
    for d in [d, dir("nothing")] {
        assert_eq!(gate(&["init", "--dir", s(&d)]).0, 0);
        assert!(d.join("platinum.key").is_file() && d.join("ledger").is_dir());
        let before = tree(&d);
        let (rc, _, err) = gate(&["init", "--dir", s(&d)]);
        assert!(rc == 1 && err.contains("already initialised"), "{err}");
        assert_eq!(tree(&d), before);
    }
}

// Unix only: the shell's file size limit makes the write of the key fail.
#[cfg(unix)]
#[test]
fn fs7_an_init_that_fails_leaves_no_key() {
    let d = dir("fails").join("new");
    let o = Command::new("sh")
        .args([
            "-c",
            "trap '' XFSZ; ulimit -f 0; exec \"$0\" init --dir \"$1\"",
        ])
        .args([env!("CARGO_BIN_EXE_entropa-gate"), s(&d)])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert!(d.is_dir());
    assert!(!d.join("platinum.key").exists(), "a key was left");
    // and the next try is not held up by the failed one
    assert_eq!(gate(&["init", "--dir", s(&d)]).0, 0);
}
