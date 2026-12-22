//! The copy a server takes of a ledger before a long verify or export: it goes into a directory it creates itself (never one
//! that already exists or a link), private to the user, under a name nobody can guess, and is removed when dropped.
//! Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_platinum::{snapshot, snapshot_at};
use std::path::{Path, PathBuf};

fn tmp(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("snap-{name}-{}-{nanos}", std::process::id()))
}

/// A node directory with a ledger of two small files.
fn node(name: &str) -> PathBuf {
    let d = tmp(name);
    std::fs::create_dir_all(d.join("ledger")).unwrap();
    std::fs::write(d.join("ledger/records.log"), "00\n").unwrap();
    std::fs::write(d.join("ledger/checkpoints.log"), "").unwrap();
    d
}

#[test]
fn sd1_a_directory_that_already_exists_at_the_name_is_refused_and_left_alone() {
    let d = node("sd1");
    let root = tmp("sd1-root");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("planted"), "x").unwrap();
    let r = snapshot_at(&d, "ledger", &root);
    assert!(
        r.is_err(),
        "a snapshot was taken into a directory that already existed"
    );
    drop(r);
    assert!(
        root.join("planted").exists(),
        "the existing directory was changed or removed"
    );
    assert!(
        !root.join("ledger").exists(),
        "ledger files were copied into the existing directory"
    );
}

#[cfg(unix)]
#[test]
fn sd2_a_link_at_the_name_is_refused_and_its_target_left_alone() {
    let d = node("sd2");
    let target = tmp("sd2-target");
    std::fs::create_dir_all(&target).unwrap();
    let root = tmp("sd2-root");
    std::os::unix::fs::symlink(&target, &root).unwrap();
    let r = snapshot_at(&d, "ledger", &root);
    assert!(r.is_err(), "a snapshot was taken through a link");
    drop(r);
    assert!(target.is_dir(), "the link target was removed");
    assert!(
        !target.join("ledger").exists(),
        "ledger files were copied through the link"
    );
}

#[cfg(unix)]
#[test]
fn sd3_the_copy_is_private_to_the_user() {
    use std::os::unix::fs::PermissionsExt;
    let d = node("sd3");
    let root = tmp("sd3-root");
    let s = snapshot_at(&d, "ledger", &root).unwrap();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode(s.dir()) & 0o077,
        0,
        "the copy directory is open to others: {:o}",
        mode(s.dir())
    );
    assert_eq!(
        mode(&s.dir().join("ledger")) & 0o077,
        0,
        "the ledger copy directory is open to others"
    );
    let f = s.dir().join("ledger/records.log");
    assert_eq!(
        mode(&f) & 0o077,
        0,
        "a copied file is open to others: {:o}",
        mode(&f)
    );
}

#[test]
fn sd4_the_name_carries_128_random_bits_and_the_copy_goes_when_dropped() {
    let d = node("sd4");
    let a = snapshot(&d, "ledger").unwrap();
    let b = snapshot(&d, "ledger").unwrap();
    let tail = |s: &entropa_platinum::Snapshot| {
        s.dir()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .rsplit('-')
            .next()
            .unwrap()
            .to_string()
    };
    for t in [tail(&a), tail(&b)] {
        assert!(
            t.len() == 32 && t.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')),
            "the snapshot name does not end with 128 random bits in hex: {t:?}"
        );
    }
    assert_ne!(tail(&a), tail(&b));
    let p = a.dir().to_path_buf();
    assert!(p.join("ledger/records.log").exists());
    drop(a);
    assert!(!p.exists(), "the copy was not removed when dropped");
}
