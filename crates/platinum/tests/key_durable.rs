//! A new key file is made durable before it is used: its bytes are synced and its name is made durable by a directory sync, it
//! never appears at its path cut or empty (it is written under another name first), and a failed directory sync refuses the
//! key and leaves no key file behind. No power-loss rig exists: the ledger's test seam records the syncs. Unix (the key
//! commands refuse elsewhere). Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_ledger::durable::seam;
use entropa_platinum::{init, keys_add, Ledger};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

#[cfg(unix)]
static SEQ: AtomicU32 = AtomicU32::new(0);

#[cfg(unix)]
fn dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!("key-durable-{tag}-{}-{n}", std::process::id()))
}
#[cfg(unix)]
fn names(d: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(d)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    v.sort();
    v
}

#[cfg(unix)]
#[test]
fn kd1_a_new_key_file_is_synced_and_its_name_made_durable() {
    let d = dir("kd1");
    init(&d).unwrap();
    let (c0, s0, r0) = (seam::count(), seam::data_syncs(), seam::renames());
    keys_add(&d, Ledger::Council).unwrap();
    assert_eq!(
        seam::count() - c0,
        1,
        "the new key file's name is not made durable"
    );
    assert!(
        seam::data_syncs() - s0 >= 1,
        "the new key file's bytes are not synced"
    );
    assert_eq!(
        seam::renames() - r0,
        1,
        "the key file was not written under another name first"
    );
    assert!(
        names(&d).iter().all(|n| !n.contains(".tmp")),
        "a temporary file was left behind: {:?}",
        names(&d)
    );
    let text = std::fs::read_to_string(d.join("council.key")).unwrap();
    assert_eq!(text.len(), 65, "one line of 64 hex characters");
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(d.join("council.key"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[cfg(unix)]
#[test]
fn kd2_init_makes_both_key_files_durable() {
    let d = dir("kd2");
    let (c0, r0) = (seam::count(), seam::renames());
    init(&d).unwrap();
    assert!(
        seam::count() - c0 >= 2,
        "init: the key files' names are not made durable"
    );
    assert_eq!(
        seam::renames() - r0,
        2,
        "init: the key files were not written under other names first"
    );
}

#[cfg(unix)]
#[test]
fn kd3_a_failed_directory_sync_refuses_the_key_and_leaves_no_key_file() {
    let d = dir("kd3");
    init(&d).unwrap();
    let before = names(&d);
    seam::fail_next();
    assert!(
        keys_add(&d, Ledger::Council).is_err(),
        "a key was created though its file name may not be durable"
    );
    assert_eq!(
        names(&d),
        before,
        "a key file or a temporary file was left behind"
    );
}

#[cfg(unix)]
#[test]
fn kd4_an_existing_key_file_is_still_never_overwritten() {
    let d = dir("kd4");
    init(&d).unwrap();
    let k = std::fs::read(d.join("decisions.key")).unwrap();
    assert!(keys_add(&d, Ledger::Decisions).is_err());
    assert_eq!(std::fs::read(d.join("decisions.key")).unwrap(), k);
}

// Unix only: init makes key files, and other platforms accept none yet.
#[cfg(unix)]
#[test]
fn kd5_an_init_that_fails_at_any_step_leaves_no_key() {
    let d = dir("kd5-whole");
    let before = seam::count();
    init(&d).unwrap();
    let steps = seam::count() - before;
    assert!(steps >= 4, "the folder, two keys and the store: {steps}");
    for n in 0..steps {
        let d = dir("kd5");
        seam::fail_after(n);
        assert!(init(&d).is_err(), "step {n}");
        let left = if d.exists() { names(&d) } else { vec![] };
        assert!(left.iter().all(|n| !n.contains("key")), "{n}: {left:?}");
    }
}
