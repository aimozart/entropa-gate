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
/// A folder that is new each time, and gone when the test (its thread) ends.
fn dir(tag: &str) -> PathBuf {
    thread_local!(static MADE: std::cell::RefCell<Vec<tempfile::TempDir>> = const { std::cell::RefCell::new(vec![]) });
    let t = tempfile::Builder::new().prefix(tag).tempdir().unwrap();
    let d = t.path().to_path_buf();
    MADE.with(|m| m.borrow_mut().push(t));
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
    std::fs::write(d.join("ledger/records.log"), "x").unwrap();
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
            std::fs::write(p.join("x"), "x").unwrap();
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
            "export LLVM_PROFILE_FILE=/dev/null; trap '' XFSZ; ulimit -f 0; exec \"$0\" init --dir \"$1\"",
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

// Unix only: file modes, a link, and key files are refused off Unix.
#[cfg(unix)]
#[test]
fn fs8_what_cannot_be_looked_at_is_a_node_and_an_empty_folder_is_none() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &Path, m| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    };
    let (here, below) = ("files of a node are here", "in the subfolder `node`");
    for (what, says) in [
        ("ledger", here),
        ("work", here),
        ("node", below),
        ("node/work", below),
        ("node/ledger", below),
    ] {
        let d = dir("closed");
        let p = d.join(what);
        std::fs::create_dir_all(&p).unwrap();
        for m in [0o000, 0o300, 0o400] {
            if m == 0o400 && what != "node" {
                continue; // it can be read, and is empty
            }
            mode(&p, m);
            let (rc, out, err) = gate(&["init", "--dir", s(&d)]);
            let status = gate(&["status", "--dir", s(&d)]).2;
            mode(&p, 0o700);
            assert_eq!((rc, out.as_str()), (1, ""), "{what} {m:o}: {err}");
            assert!(err.contains(says), "{what} {m:o}: {err}");
            assert_eq!(status, err, "{what} {m:o}");
            assert!(!d.join("platinum.key").exists(), "{what} {m:o}");
        }
        // it can be looked into, and there is nothing: a mount point made beforehand
        assert_eq!(gate(&["init", "--dir", s(&d)]).0, 0, "{what} is empty");
    }
    let d = dir("holds-work");
    std::fs::create_dir_all(d.join("node/work")).unwrap();
    std::fs::write(d.join("node/work/records.log"), "x").unwrap();
    let (rc, _, err) = gate(&["init", "--dir", s(&d)]);
    assert!(rc == 1 && err.contains(below), "{err}");
    // the folder itself: neither a node nor none
    let d = dir("shut");
    mode(&d, 0o000);
    let (rc, _, err) = gate(&["init", "--dir", s(&d)]);
    mode(&d, 0o700);
    assert!(rc == 1 && err.contains("cannot be looked into"), "{err}");
}

// Unix only: the signal the file size limit sends ends the program at the moment it writes the key.
#[cfg(unix)]
#[test]
fn fs9_an_init_that_is_stopped_at_the_key_does_not_block_the_next_one() {
    let d = dir("stopped");
    let o = Command::new("sh")
        .args([
            "-c",
            "export LLVM_PROFILE_FILE=/dev/null; ulimit -f 0; exec \"$0\" init --dir \"$1\"",
        ])
        .args([env!("CARGO_BIN_EXE_entropa-gate"), s(&d)])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), None, "not stopped by a signal: {o:?}");
    let key = std::fs::read(d.join("platinum.key")).ok();
    assert_eq!(key, None, "a key file without a key");
    assert_eq!(gate(&["init", "--dir", s(&d)]).0, 0);
    assert_eq!(gate(&["verify", "--dir", s(&d)]).0, 0);
}

// Unix only: init makes a key file, and other platforms accept none yet.
#[cfg(unix)]
#[test]
fn fs10_of_many_inits_at_once_one_makes_the_node() {
    for _ in 0..10 {
        let d = dir("race");
        let all: Vec<_> = (0..8)
            .map(|_| {
                let d = d.clone();
                std::thread::spawn(move || gate(&["init", "--dir", s(&d)]).0)
            })
            .collect();
        let won = all.into_iter().map(|t| t.join().unwrap());
        assert_eq!(won.filter(|rc| *rc == 0).count(), 1);
        assert_eq!(gate(&["verify", "--dir", s(&d)]).0, 0);
    }
}

// Unix only: init makes a key file, and other platforms accept none yet; and a second name of a file.
#[cfg(unix)]
#[test]
fn fs10_init_clears_a_second_name_of_the_key_and_names_any_other_leftover() {
    let d = dir("leftover");
    // stopped before the new key had its name: this file may be the only copy of a key
    let other = ".platinum.key.tmp-4242-1";
    std::fs::write(d.join(other), "aa\n").unwrap();
    let left = format!("left {other}: not the same file as platinum.key\n");
    let (rc, out, err) = gate(&["init", "--dir", s(&d)]);
    assert_eq!((rc, out), (0, format!("{left}initialised\n")), "{err}");
    // stopped after it: a second name of the key in use
    let same = ".platinum.key.tmp-4242-0";
    std::fs::hard_link(d.join("platinum.key"), d.join(same)).unwrap();
    let key = std::fs::read(d.join("platinum.key")).unwrap();
    for c in ["status", "verify"] {
        assert_eq!(gate(&[c, "--dir", s(&d)]).0, 0);
        assert!(d.join(same).exists(), "{c} took something away");
    }
    let (rc, out, err) = gate(&["init", "--dir", s(&d)]);
    assert!(rc == 1 && err.contains("already initialised"), "{err}");
    let gone = format!("removed {same}: a leftover copy of platinum.key\n");
    assert_eq!(out, format!("{gone}{left}"));
    assert!(!d.join(same).exists());
    assert_eq!(std::fs::read_to_string(d.join(other)).unwrap(), "aa\n");
    assert_eq!(std::fs::read(d.join("platinum.key")).unwrap(), key);
}

// Unix only: file modes, and init makes a key file, which other platforms do not accept yet.
#[cfg(unix)]
#[test]
fn fs11_a_freshly_formatted_disk_is_an_empty_folder() {
    use std::os::unix::fs::PermissionsExt;
    for name in ["ledger", "work", "node/ledger"] {
        let d = dir("disk");
        let found = d.join(name).join("lost+found");
        std::fs::create_dir_all(&found).unwrap();
        // only the superuser may look into it
        std::fs::set_permissions(&found, std::fs::Permissions::from_mode(0o000)).unwrap();
        let (rc, _, err) = gate(&["init", "--dir", s(&d)]);
        let after = gate(&["verify", "--dir", s(&d)]);
        std::fs::set_permissions(&found, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(rc, 0, "{name}: {err}");
        assert_eq!(after.0, 0, "{name}: {}", after.2);
    }
    // something beside it, or a file of that name, is something
    for (made, beside) in [(true, "records.log"), (false, "lost+found")] {
        let d = dir("disk-used");
        std::fs::create_dir(d.join("ledger")).unwrap();
        if made {
            std::fs::create_dir(d.join("ledger/lost+found")).unwrap();
        }
        std::fs::write(d.join("ledger").join(beside), "").unwrap();
        let (rc, _, err) = gate(&["init", "--dir", s(&d)]);
        assert!(
            rc == 1 && err.contains("files of a node are here"),
            "{beside}: {err}"
        );
    }
}

// Unix only: init makes a key file, and other platforms accept none yet.
#[cfg(unix)]
#[test]
fn fs12_init_makes_no_key_beside_a_key_of_the_other_program() {
    for name in ["decisions.key", "evidence.key", "council.key"] {
        let d = dir("other-program");
        std::fs::create_dir(d.join("ledger")).unwrap();
        std::fs::write(d.join(name), "x").unwrap();
        let before = tree(&d);
        let (rc, out, err) = gate(&["init", "--dir", s(&d)]);
        assert_eq!((rc, out.as_str()), (1, ""), "{name}: {err}");
        assert!(err.contains("files of a node are here"), "{name}: {err}");
        assert_eq!(gate(&["status", "--dir", s(&d)]).2, err, "{name}");
        assert_eq!(tree(&d), before, "{name}: something was written");
    }
}

// Unix only: init makes a key file, and other platforms accept none yet.
#[cfg(unix)]
#[test]
fn fs13_a_node_with_a_key_for_each_ledger_is_named_and_not_sent_to_look_for_a_key() {
    for name in ["decisions.key", "evidence.key", "council.key"] {
        let d = dir("each-ledger");
        assert_eq!(gate(&["init", "--dir", s(&d)]).0, 0);
        std::fs::write(d.join("ledger/records.log"), "x").unwrap();
        std::fs::rename(d.join("platinum.key"), d.join(name)).unwrap();
        let anchor = d.join("anchor");
        let before = tree(&d);
        for args in [
            vec!["init"],
            vec!["status"],
            vec!["verify"],
            vec!["check"],
            vec!["anchor", "export", "--signed", "--out", s(&anchor)],
        ] {
            let args = [args, vec!["--dir", s(&d)]].concat();
            let (rc, _, err) = gate(&args);
            assert_eq!(rc, 1, "{name}, {args:?}: {err}");
            for says in [
                "a node of entropa-platinum",
                "a key for each ledger",
                "does not read",
                "if it had a shared platinum.key too, put that one back",
            ] {
                assert!(err.contains(says), "{name}, {args:?}: {err}");
            }
            for not in ["put the node's own key file back", "backup", "init"] {
                assert!(!err.contains(not), "{name}, {args:?}: {err}");
            }
        }
        assert_eq!(tree(&d), before, "{name}: something was written");
        // with the one shared key beside it gate reads that one, as before
        std::fs::copy(d.join(name), d.join("platinum.key")).unwrap();
        assert!(!gate(&["status", "--dir", s(&d)])
            .2
            .contains("entropa-platinum"));
    }
}
