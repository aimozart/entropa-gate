//! A copy of a ledger is the whole ledger or an error: it never has fewer records or checkpoints than the original because an entry of
//! the ledger's directory was left out without a word.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_ledger::{FileStore, LedgerStore};
use entropa_platinum::{init, log_with, node_signer, snapshot, verify_with};
use std::path::{Path, PathBuf};

static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn tmp(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "whole-{name}-{}-{nanos}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ))
}

const DEC: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"run-ro","provider":"vertex","model_id":"m-1","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;

/// A node with `n` decisions; returns its directory and public key.
fn node(name: &str, n: usize) -> (PathBuf, String) {
    let d = tmp(name);
    init(&d).unwrap();
    let signer = node_signer(&d).unwrap();
    for _ in 0..n {
        log_with(&d, &*signer, DEC).unwrap();
    }
    let pk = signer.pubkey_hex();
    (d, pk)
}

const FILES: [&str; 6] = [
    "records.log",
    "checkpoints.log",
    "witnesses.log",
    "ledger.id",
    "witness-statements.jsonl",
    "witness-state.json",
];

/// A node with three decisions and every file a ledger can have.
fn full(name: &str) -> (PathBuf, String) {
    let (d, pk) = node(name, 3);
    let l = d.join("ledger");
    let mut s = FileStore::open(&l).unwrap();
    s.put_witness("{}").unwrap();
    drop(s);
    let id = "3c".repeat(32);
    let header = format!(r#"{{"log_id":"{id}","role":"decisions","format":3}}"#);
    std::fs::write(l.join("ledger.id"), header).unwrap();
    std::fs::write(l.join("witness-statements.jsonl"), "").unwrap();
    std::fs::write(l.join("witness-state.json"), "{}").unwrap();
    assert_eq!(verify_with(&d, &pk).unwrap(), WHOLE);
    (d, pk)
}
/// What a refusal calls an entry that is not one of the ledger's own files (its name stands in the server's log).
const FOREIGN: &str = "an entry that is not a plain file";
const WHOLE: &str = "OK records=3 checkpoints=3";

/// The copy is refused and the refusal names `entry`; otherwise what the copy verifies as.
fn refused_by_name(d: &Path, pk: &str, entry: &str) -> Result<(), String> {
    match snapshot(d, "ledger") {
        Err(e) if e.contains(entry) => Ok(()),
        Err(e) => Err(format!("{entry} is not named: {e}")),
        Ok(s) => Err(format!("{entry}: copied as {:?}", verify_with(s.dir(), pk))),
    }
}

#[test]
fn sw1_a_whole_ledger_is_copied_whole_and_other_folders_are_left_out() {
    let (d, pk) = full("sw1");
    std::fs::create_dir(d.join("ledger/notes")).unwrap();
    let s = snapshot(&d, "ledger").unwrap();
    assert_eq!(verify_with(s.dir(), &pk).unwrap(), WHOLE);
    for f in FILES {
        let (a, b) = (d.join("ledger").join(f), s.dir().join("ledger").join(f));
        assert_eq!(std::fs::read(a).unwrap(), std::fs::read(b).unwrap(), "{f}");
    }
    assert!(!s.dir().join("ledger/notes").exists());
    // no ledger yet: an empty copy, as before
    let (d, _) = node("sw1b", 0);
    assert!(snapshot(&d, "never-made").is_ok());
}

// Unix only: makes symbolic links
#[cfg(unix)]
#[test]
fn sw2_a_ledger_file_that_is_a_link_refuses_the_copy_one_at_a_time_and_all_together() {
    let link = |d: &Path, f: &str| {
        let (at, away) = (d.join("ledger").join(f), d.join(format!("away-{f}")));
        std::fs::rename(&at, &away).unwrap();
        std::os::unix::fs::symlink(&away, &at).unwrap();
    };
    let mut wrong = Vec::new();
    for f in FILES {
        let (d, pk) = full("sw2");
        link(&d, f);
        wrong.extend(refused_by_name(&d, &pk, f).err());
    }
    let (d, pk) = full("sw2all");
    FILES.iter().for_each(|f| link(&d, f));
    wrong.extend(refused_by_name(&d, &pk, "").err());
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn sw3_a_folder_with_the_name_of_a_ledger_file_refuses_the_copy() {
    let mut wrong = Vec::new();
    for f in FILES {
        let (d, pk) = full("sw3");
        std::fs::rename(d.join("ledger").join(f), d.join("away")).unwrap();
        std::fs::create_dir(d.join("ledger").join(f)).unwrap();
        wrong.extend(refused_by_name(&d, &pk, f).err());
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

// Unix only: makes a symbolic link and a named pipe
#[cfg(unix)]
#[test]
fn sw4_any_other_entry_that_is_not_a_plain_file_or_a_folder_refuses_the_copy() {
    let (d, pk) = full("sw4");
    std::os::unix::fs::symlink("nowhere", d.join("ledger/other")).unwrap();
    let link = refused_by_name(&d, &pk, FOREIGN);
    let (d, pk) = full("sw4b");
    let made = std::process::Command::new("mkfifo")
        .arg(d.join("ledger/a-pipe"))
        .status()
        .unwrap();
    assert!(made.success());
    let pipe = refused_by_name(&d, &pk, FOREIGN);
    assert_eq!((link, pipe), (Ok(()), Ok(())));
}

// Unix only: makes symbolic links
#[cfg(unix)]
#[test]
fn sw5_a_ledger_folder_that_is_there_but_cannot_be_entered_is_not_an_empty_ledger() {
    let (d, pk) = full("sw5");
    std::fs::rename(d.join("ledger"), d.join("away")).unwrap();
    std::os::unix::fs::symlink("nowhere", d.join("ledger")).unwrap();
    let broken = refused_by_name(&d, &pk, "ledger");
    std::fs::remove_file(d.join("ledger")).unwrap();
    std::fs::write(d.join("ledger"), "").unwrap();
    let file = refused_by_name(&d, &pk, "ledger");
    // a link to the real folder is the whole ledger, as before
    std::fs::remove_file(d.join("ledger")).unwrap();
    std::os::unix::fs::symlink(d.join("away"), d.join("ledger")).unwrap();
    let s = snapshot(&d, "ledger").unwrap();
    assert_eq!(verify_with(s.dir(), &pk).unwrap(), WHOLE);
    assert_eq!((broken, file), (Ok(()), Ok(())));
}

#[test]
fn sw6_a_file_of_another_name_that_goes_away_while_the_ledger_is_copied_is_left_out() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    let (d, pk) = full("sw6");
    let done = AtomicBool::new(false);
    let refused: Vec<String> = std::thread::scope(|s| {
        // writers that make and remove temporary files all the time, as a file replaced whole does
        for w in 0..4 {
            let (at, done) = (d.join("ledger"), &done);
            s.spawn(move || {
                for i in 0u64.. {
                    if done.load(SeqCst) {
                        return;
                    }
                    let p = at.join(format!(".state.tmp-{w}-{}", i % 7));
                    std::fs::write(&p, "x").unwrap();
                    std::fs::remove_file(&p).unwrap();
                }
            });
        }
        let refused = (0..400)
            .filter_map(|_| match snapshot(&d, "ledger") {
                Ok(s) => {
                    assert_eq!(verify_with(s.dir(), &pk).unwrap(), WHOLE);
                    None
                }
                Err(e) => Some(e),
            })
            .collect();
        done.store(true, SeqCst);
        refused
    });
    assert!(
        refused.is_empty(),
        "{} of 400 copies refused, the first: {}",
        refused.len(),
        refused[0]
    );
}
