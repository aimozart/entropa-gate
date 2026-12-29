//! `init` makes keys only where no node is in sight: beside what is left of a node new keys could not verify what is there. A refused
//! or failed `init` leaves the directory as it was.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[cfg(unix)]
use std::path::{Path, PathBuf};

/// Folders a test made, cleared when the test (its thread) ends.
#[cfg(unix)]
struct Made(Vec<PathBuf>);
#[cfg(unix)]
impl Drop for Made {
    fn drop(&mut self) {
        for d in &self.0 {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

/// A folder that is new each time: a name that is already there is passed over.
#[cfg(unix)]
fn dir(name: &str) -> PathBuf {
    thread_local!(static MADE: std::cell::RefCell<Made> = const { std::cell::RefCell::new(Made(vec![])) });
    let d = (0..)
        .map(|n| {
            std::env::temp_dir().join(format!("platinum-init-{}-{name}-{n}", std::process::id()))
        })
        .find(|d| match std::fs::create_dir(d) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(e) => panic!("{e}"),
        })
        .unwrap();
    MADE.with(|m| m.borrow_mut().0.push(d.clone()));
    d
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

// Unix only: init makes key files, and other platforms accept none yet.
#[cfg(unix)]
#[test]
fn in1_init_makes_no_keys_beside_what_is_left_of_a_node() {
    let here = "files of a node are here";
    let below = "there is a node in the subfolder `node`";
    for (i, (name, folder, says)) in [
        ("ledger", true, here),
        ("ledger", false, here),
        ("evidence-ledger", true, here),
        ("council-ledger", true, here),
        ("node/ledger", true, below),
        ("node/decisions.key", false, below),
        ("node/evidence.key", false, below),
        ("node/council.key", false, below),
        ("node/platinum.key", false, below),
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
        let before = tree(&d);
        let r = entropa_platinum::init(&d);
        assert_eq!(tree(&d), before, "{name}: something was written");
        let said = r.unwrap_err();
        assert!(said.contains(says), "{name}: {said}");
        assert!(!said.contains("init"), "{name}: {said}");
    }
}

// Unix only: init makes key files, and other platforms accept none yet.
#[cfg(unix)]
#[test]
fn in2_init_still_works_in_an_empty_folder_beside_foreign_files_and_only_once() {
    let d = dir("foreign");
    std::fs::create_dir_all(d.join("node")).unwrap();
    std::fs::write(d.join("node/index.js"), "x").unwrap();
    std::fs::write(d.join("notes.txt"), "x").unwrap();
    for d in [d, dir("nothing"), dir("nothing").join("new")] {
        entropa_platinum::init(&d).unwrap();
        assert!(d.join("decisions.key").is_file() && d.join("evidence.key").is_file());
        assert!(d.join("ledger").is_dir());
        let before = tree(&d);
        assert_eq!(
            entropa_platinum::init(&d),
            Err("already initialised".into())
        );
        assert_eq!(tree(&d), before);
    }
}

// Unix only: init makes key files, and other platforms accept none yet; and a link.
#[cfg(unix)]
#[test]
fn in3_an_init_that_fails_at_the_second_key_leaves_the_first_one_neither() {
    let d = dir("second");
    // a link to nothing: not a key that is there, and a name that cannot be made
    std::os::unix::fs::symlink("nothing", d.join("evidence.key")).unwrap();
    let before = tree(&d);
    assert!(entropa_platinum::init(&d).is_err());
    assert_eq!(tree(&d), before, "a key was left");
}

// Unix only: file modes, and init makes key files, which other platforms do not accept yet.
#[cfg(unix)]
#[test]
fn in4_a_closed_subfolder_is_a_node_and_empty_folders_are_none() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &Path, m| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    };
    let d = dir("closed");
    std::fs::create_dir(d.join("node")).unwrap();
    mode(&d.join("node"), 0o000);
    let r = entropa_platinum::init(&d);
    mode(&d.join("node"), 0o700);
    assert!(r.unwrap_err().contains("in the subfolder `node`"));
    for name in ["ledger", "evidence-ledger", "council-ledger"] {
        std::fs::create_dir(d.join(name)).unwrap();
    }
    entropa_platinum::init(&d).unwrap();
}

// Unix only: init makes key files, and other platforms accept none yet.
#[cfg(unix)]
#[test]
fn in5_a_freshly_formatted_disk_is_an_empty_folder() {
    for name in ["ledger", "evidence-ledger", "node/ledger"] {
        let d = dir("disk");
        std::fs::create_dir_all(d.join(name).join("lost+found")).unwrap();
        entropa_platinum::init(&d).unwrap();
        // the ledger can be used beside it
        let key =
            entropa_platinum::node_signer_for(&d, entropa_platinum::Ledger::Decisions).unwrap();
        let verdict = entropa_platinum::verify_with(&d, &key.pubkey_hex());
        assert!(verdict.is_ok(), "{name}: {verdict:?}");
    }
}
