//! A read-only open that runs while a writer appends must not refuse a sound ledger: it can catch the line being written before its
//! newline, or read the records before an append and the checkpoints after it. Controls: a cut line, a checkpoint ahead of its
//! records and a changed record that STAY are still refused every time, with the same error text, and reading changes no file.
//! Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::transparency_log::TransparencyLog;
use entropa_core::Probe;
use entropa_ledger::{FileStore, LedgerStore};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

static SEQ: AtomicU32 = AtomicU32::new(0);

fn dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!("ro-live-{tag}-{}-{n}", std::process::id()))
}
fn rec(i: usize) -> Vec<u8> {
    format!("record-{i}").into_bytes()
}
fn key() -> Probe {
    Probe::from_signing_key_hex(&hex::encode([4u8; 32])).unwrap()
}
/// A closed store with `n` records and a checkpoint after each.
fn ledger(tag: &str, n: usize) -> PathBuf {
    let d = dir(tag);
    let mut s = FileStore::open(&d).unwrap();
    let mut log = TransparencyLog::new();
    let k = key();
    for i in 0..n {
        s.append(&rec(i)).unwrap();
        log.append(&rec(i));
        s.put_checkpoint(&log.checkpoint(&k, 100 + i as u64))
            .unwrap();
    }
    d
}
fn snapshot(d: &Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(d)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            let name = e.file_name().to_string_lossy().to_string();
            (name, std::fs::read(e.path()).unwrap_or_default())
        })
        .collect();
    v.sort();
    v
}
fn err_text(d: &Path) -> String {
    match FileStore::open_read_only(d) {
        Ok(_) => "opened".into(),
        Err(e) => format!("{e:?}"),
    }
}

#[test]
fn lw1_readers_racing_a_live_writer_never_see_a_sound_ledger_as_corrupt() {
    let d = ledger("lw1", 1);
    let stop = Arc::new(AtomicBool::new(false));
    let readers: Vec<_> = (0..4)
        .map(|_| {
            let (d, stop) = (d.clone(), stop.clone());
            std::thread::spawn(move || {
                let (mut opens, mut refused) = (0u32, Vec::new());
                while !stop.load(Ordering::SeqCst) {
                    opens += 1;
                    if let Err(e) = FileStore::open_read_only(&d) {
                        refused.push(format!("{e:?}"));
                    }
                }
                (opens, refused)
            })
        })
        .collect();
    let mut s = FileStore::open(&d).unwrap();
    let mut log = TransparencyLog::new();
    log.append(&rec(0));
    let k = key();
    for i in 1..=1000 {
        s.append(&rec(i)).unwrap();
        log.append(&rec(i));
        s.put_checkpoint(&log.checkpoint(&k, 100 + i as u64))
            .unwrap();
    }
    stop.store(true, Ordering::SeqCst);
    let mut opens = 0;
    let mut refused = Vec::new();
    for r in readers {
        let (o, f) = r.join().unwrap();
        opens += o;
        refused.extend(f);
    }
    assert!(opens >= 4, "the readers did not run");
    assert!(
        refused.is_empty(),
        "{} of {opens} read-only opens refused a sound ledger during 1,000 appends, e.g. {:?}",
        refused.len(),
        refused.first()
    );
    // and the ledger they read is the whole one
    assert_eq!(FileStore::open_read_only(&d).unwrap().len(), 1001);
}

#[test]
fn lw2_a_cut_line_that_stays_is_refused_every_time_with_the_same_text() {
    for file in ["records.log", "checkpoints.log", "witnesses.log"] {
        let d = ledger("lw2", 3);
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(d.join(file))
            .unwrap()
            .write_all(b"7265")
            .unwrap();
        let snap = snapshot(&d);
        for _ in 0..5 {
            let m = err_text(&d);
            assert!(m.contains("file ends with a partial line"), "{file}: {m}");
        }
        assert_eq!(snapshot(&d), snap, "{file}: reading changed the files");
    }
}

#[test]
fn lw3_a_checkpoint_ahead_of_its_records_that_stays_is_refused_every_time() {
    let d = ledger("lw3", 4);
    let r = std::fs::read_to_string(d.join("records.log")).unwrap();
    let keep: String = r.lines().take(3).map(|l| format!("{l}\n")).collect();
    std::fs::write(d.join("records.log"), keep).unwrap();
    let snap = snapshot(&d);
    for _ in 0..5 {
        let m = err_text(&d);
        assert!(m.contains("a checkpoint does not match the records"), "{m}");
    }
    assert_eq!(snapshot(&d), snap, "reading changed the files");
}

#[test]
fn lw4_a_changed_record_is_refused_every_time_with_the_same_text() {
    let d = ledger("lw4", 4);
    let r = std::fs::read_to_string(d.join("records.log")).unwrap();
    let mut lines: Vec<String> = r.lines().map(str::to_string).collect();
    lines[1] = hex::encode(b"record-X");
    std::fs::write(d.join("records.log"), lines.join("\n") + "\n").unwrap();
    let snap = snapshot(&d);
    for _ in 0..5 {
        let m = err_text(&d);
        assert!(m.contains("a checkpoint does not match the records"), "{m}");
    }
    assert_eq!(snapshot(&d), snap, "reading changed the files");
}
