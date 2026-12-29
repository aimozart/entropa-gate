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

// Unix only: makes named pipes
#[cfg(unix)]
#[test]
fn it3_a_pipe_or_a_folder_in_place_of_a_ledger_file_is_an_error_and_never_waited_for() {
    let d = scratch("it3");
    let mut wrong = Vec::new();
    for f in [
        "records.log",
        "checkpoints.log",
        "witnesses.log",
        "ledger.id",
    ] {
        for what in ["pipe", "folder"] {
            let l = d.join(format!("{what}-{f}"));
            std::fs::create_dir(&l).unwrap();
            if what == "pipe" {
                let made = std::process::Command::new("mkfifo").arg(l.join(f)).status();
                assert!(made.unwrap().success());
            } else {
                std::fs::create_dir(l.join(f)).unwrap();
            }
            for (how, plain) in [("open_if_there", false), ("open_read_only", true)] {
                let (at, (tx, rx)) = (l.clone(), std::sync::mpsc::channel());
                // a thread that waits on the pipe for ever ends with the test process
                std::thread::spawn(move || {
                    let r = if plain {
                        FileStore::open_read_only(&at).map(|s| Some(s.len()))
                    } else {
                        FileStore::open_if_there(&at).map(|s| s.map(|s| s.len()))
                    };
                    tx.send(r.map_err(|e| format!("{e:?}")))
                });
                match rx.recv_timeout(std::time::Duration::from_secs(3)) {
                    Err(_) => wrong.push(format!("{how}, {what} at {f}: still waiting after 3 s")),
                    Ok(Ok(v)) => wrong.push(format!("{how}, {what} at {f}: {v:?}")),
                    Ok(Err(e)) if !plain && !e.contains(f) => {
                        wrong.push(format!("{how}, {what} at {f}: not named: {e}"));
                    }
                    Ok(Err(_)) => {}
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} wrong: {wrong:#?}", wrong.len());
}

// Unix only: makes symbolic links and named pipes
#[cfg(unix)]
#[test]
fn it4_a_link_or_a_pipe_in_place_of_the_writer_lock_is_refused_and_no_file_is_made_elsewhere() {
    let d = scratch("it4");
    let outside = d.join("outside");
    std::fs::create_dir(d.join("linked")).unwrap();
    std::os::unix::fs::symlink(&outside, d.join("linked/.lock")).unwrap();
    let linked = FileStore::open(&d.join("linked")).is_err();
    std::fs::create_dir(d.join("piped")).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(d.join("piped/.lock"))
        .status();
    assert!(made.unwrap().success());
    let piped = FileStore::open(&d.join("piped")).is_err();
    assert_eq!(
        (linked, outside.exists(), piped),
        (true, false, true),
        "(link refused, file made elsewhere, pipe refused)"
    );
    // an ordinary lock is made, and used again
    for _ in 0..2 {
        drop(FileStore::open(&d.join("plain")).unwrap());
    }
    assert!(d.join("plain/.lock").is_file());
}

#[test]
fn it5_many_that_open_a_new_ledger_at_once_get_it_or_are_told_that_another_has_it() {
    let mut wrong = Vec::new();
    for round in 0..100 {
        let at = scratch("it5").join(format!("ledger-{round}"));
        std::fs::create_dir(&at).unwrap();
        let start = std::sync::Barrier::new(8);
        let got: Vec<_> = std::thread::scope(|s| {
            let all: Vec<_> = (0..8)
                .map(|_| {
                    s.spawn(|| {
                        start.wait();
                        FileStore::open(&at).map(drop).map_err(|e| format!("{e:?}"))
                    })
                })
                .collect();
            all.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(got.iter().any(Result::is_ok), "nobody got it");
        wrong.extend(
            got.into_iter()
                .filter_map(Result::err)
                .filter(|e| !e.contains("another writer holds its lock file")),
        );
    }
    assert!(wrong.is_empty(), "{}: {:?}", wrong.len(), wrong.first());
}
