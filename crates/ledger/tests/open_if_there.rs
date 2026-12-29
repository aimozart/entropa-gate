//! `FileStore::open_if_there` says "no ledger yet" only when nothing at all is at the path; whatever else is there and does not open
//! as a ledger is an error.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_ledger::{FileStore, LedgerStore};
use std::path::{Path, PathBuf};

fn scratch(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("if-there-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}
/// The number of records, or that there is no ledger, or the error.
fn open(at: &Path) -> Result<Option<usize>, String> {
    FileStore::open_if_there(at)
        .map(|s| s.map(|s| s.len()))
        .map_err(|e| format!("{e:?}"))
}

#[test]
fn it1_nothing_there_is_no_ledger_and_an_empty_folder_is_an_empty_one() {
    let d = scratch("it1");
    assert_eq!(open(&d.join("ledger")), Ok(None));
    assert_eq!(open(&d.join("no/such/parent")), Ok(None));
    assert!(!d.join("ledger").exists(), "a read made the folder");
    std::fs::create_dir(d.join("ledger")).unwrap();
    assert_eq!(open(&d.join("ledger")), Ok(Some(0)));
    std::fs::write(d.join("file"), "").unwrap();
    assert!(open(&d.join("file")).is_err(), "a plain file");
}

// Unix only: makes symbolic links
#[cfg(unix)]
#[test]
fn it2_a_link_that_leads_nowhere_is_an_error_for_the_folder_and_for_each_of_its_files() {
    use std::os::unix::fs::symlink;
    let d = scratch("it2");
    symlink("nowhere", d.join("ledger")).unwrap();
    assert!(open(&d.join("ledger")).is_err());
    for f in [
        "records.log",
        "checkpoints.log",
        "witnesses.log",
        "ledger.id",
    ] {
        let l = d.join(format!("with-{f}"));
        std::fs::create_dir(&l).unwrap();
        symlink("nowhere", l.join(f)).unwrap();
        let e = open(&l).expect_err(f);
        assert!(e.contains(f), "{e}");
    }
    // links that lead somewhere are followed, as before
    std::fs::create_dir(d.join("real")).unwrap();
    std::fs::write(d.join("empty"), "").unwrap();
    symlink(d.join("empty"), d.join("real/records.log")).unwrap();
    symlink(d.join("real"), d.join("linked")).unwrap();
    assert_eq!(open(&d.join("linked")), Ok(Some(0)));
}
