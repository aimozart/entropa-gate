//! A crash between linking a new key file to its name and removing the temporary name leaves a second name for the key,
//! `.<key file>.tmp-<pid>-<n>`, in the node directory. The sweep, run by the key-writing commands only (`init`, `keys-add`),
//! removes such a name when it is a regular file on the same device and inode as the key file it names, and reports every
//! other name of that exact pattern without removing it (a different file may be the only copy of a key). Links are never
//! followed, other names and other directories are never touched, and the reading commands never sweep. Synthetic keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Unix only: the sweep compares device and inode, and the tests plant hard links and symlinks.
#[cfg(unix)]
use entropa_platinum::{init, sweep_key_copies};
// Unix only: the sweep compares device and inode, and the tests plant hard links and symlinks.
#[cfg(unix)]
use std::path::{Path, PathBuf};
// Unix only: the sweep compares device and inode, and the tests plant hard links and symlinks.
#[cfg(unix)]
use std::process::Command;

// Unix only: the sweep compares device and inode, and the tests plant hard links and symlinks.
#[cfg(unix)]
fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("keysweep-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}
// Unix only: the sweep compares device and inode, and the tests plant hard links and symlinks.
#[cfg(unix)]
fn node(tag: &str) -> PathBuf {
    let d = scratch(tag).join("node");
    init(&d).unwrap();
    d
}
// Unix only: the sweep compares device and inode, and the tests plant hard links and symlinks.
#[cfg(unix)]
fn exists(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok()
}
/// a same-inode copy, a different-inode lookalike, a link, an orphan, names that do not match, and a copy below the directory
// Unix only: the sweep compares device and inode, and the tests plant hard links and symlinks.
#[cfg(unix)]
fn plant(d: &Path) {
    std::fs::hard_link(d.join("decisions.key"), d.join(".decisions.key.tmp-4242-0")).unwrap();
    std::fs::write(
        d.join(".evidence.key.tmp-4242-1"),
        std::fs::read(d.join("evidence.key")).unwrap(),
    )
    .unwrap();
    std::os::unix::fs::symlink("decisions.key", d.join(".decisions.key.tmp-4242-2")).unwrap();
    std::fs::write(d.join(".council.key.tmp-4242-3"), b"00\n").unwrap();
    for n in [
        ".decisions.key.tmp-4242-x",
        "decisions.key.tmp-4242-0",
        ".decisions.key.tmp-4242-0.bak",
        ".decisions.key.tmp-4242",
        ".other.key.tmp-1-1",
    ] {
        std::fs::hard_link(d.join("decisions.key"), d.join(n)).unwrap();
    }
    std::fs::create_dir_all(d.join("sub")).unwrap();
    std::fs::hard_link(
        d.join("decisions.key"),
        d.join("sub/.decisions.key.tmp-1-1"),
    )
    .unwrap();
}
// Unix only: the sweep compares device and inode, and the tests plant hard links and symlinks.
#[cfg(unix)]
const UNTOUCHED: [&str; 10] = [
    ".evidence.key.tmp-4242-1",
    ".decisions.key.tmp-4242-2",
    ".council.key.tmp-4242-3",
    ".decisions.key.tmp-4242-x",
    "decisions.key.tmp-4242-0",
    ".decisions.key.tmp-4242-0.bak",
    ".decisions.key.tmp-4242",
    ".other.key.tmp-1-1",
    "sub/.decisions.key.tmp-1-1",
    "decisions.key",
];
// Unix only: the sweep compares device and inode, and the tests plant hard links and symlinks.
#[cfg(unix)]
fn exe() -> &'static str {
    env!("CARGO_BIN_EXE_entropa-platinum")
}

// Unix only: the sweep compares device and inode, and the tests plant hard links and symlinks.
#[cfg(unix)]
#[test]
fn k1_only_a_same_inode_copy_is_removed_and_every_name_of_the_pattern_gets_one_line() {
    let d = node("k1");
    let key = std::fs::read(d.join("decisions.key")).unwrap();
    plant(&d);
    let lines = sweep_key_copies(&d);
    assert_eq!(
        lines,
        [
            "left .council.key.tmp-4242-3: not the same file as council.key",
            "removed .decisions.key.tmp-4242-0: a leftover copy of decisions.key",
            "left .decisions.key.tmp-4242-2: not a regular file",
            "left .evidence.key.tmp-4242-1: not the same file as evidence.key",
        ]
    );
    assert!(
        !exists(&d.join(".decisions.key.tmp-4242-0")),
        "the same-inode copy is still there"
    );
    for n in UNTOUCHED {
        assert!(exists(&d.join(n)), "{n} was removed");
    }
    assert_eq!(
        std::fs::read(d.join("decisions.key")).unwrap(),
        key,
        "the key file changed"
    );
    // a second sweep finds only what it left
    assert_eq!(sweep_key_copies(&d).len(), 3);
}

// Unix only: the sweep compares device and inode, and the tests plant hard links and symlinks.
#[cfg(unix)]
#[test]
fn k2_the_reading_commands_never_sweep_and_keys_add_does() {
    let d = node("k2");
    plant(&d);
    let ds = d.to_str().unwrap();
    for args in [
        vec!["pubkey", ds],
        vec!["keys-check", ds],
        vec!["verify", ds],
    ] {
        let o = Command::new(exe()).args(&args).output().unwrap();
        assert!(
            exists(&d.join(".decisions.key.tmp-4242-0")),
            "{args:?} removed the copy: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    let o = Command::new(exe())
        .args(["keys-add", ds, "council"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(
        out.lines()
            .any(|l| l == "removed .decisions.key.tmp-4242-0: a leftover copy of decisions.key"),
        "{out}"
    );
    assert_eq!(out.lines().last(), Some("created council.key"), "{out}");
    assert!(!exists(&d.join(".decisions.key.tmp-4242-0")));
    for n in UNTOUCHED {
        assert!(exists(&d.join(n)), "{n} was removed");
    }
}

// Unix only: the sweep compares device and inode, and the tests plant hard links and symlinks.
#[cfg(unix)]
#[test]
fn k3_init_sweeps_before_it_refuses_an_initialised_directory() {
    let d = node("k3");
    std::fs::hard_link(d.join("evidence.key"), d.join(".evidence.key.tmp-7-0")).unwrap();
    let o = Command::new(exe())
        .args(["init", d.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !o.status.success(),
        "init of an initialised directory succeeded"
    );
    assert_eq!(
        String::from_utf8(o.stdout).unwrap(),
        "removed .evidence.key.tmp-7-0: a leftover copy of evidence.key\n"
    );
    assert!(!exists(&d.join(".evidence.key.tmp-7-0")));
}
