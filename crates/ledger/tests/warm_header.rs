//! A warm writer notices a change to the ledger header, so it does not go on appending to a ledger that no longer opens.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_ledger::{FileStore, LedgerStore};
use std::path::PathBuf;

fn ledger(tag: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("warm-header-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let mut s = FileStore::open(&d).unwrap();
    s.append(b"record").unwrap();
    let mut t = entropa_core::transparency_log::TransparencyLog::new();
    t.append(b"record");
    let key = Probe::from_signing_key_hex(&hex::encode([6u8; 32])).unwrap();
    s.put_checkpoint(&t.checkpoint(&key, 100)).unwrap();
    drop(s);
    d
}

#[test]
fn wh1_a_header_that_appears_or_changes_under_a_warm_writer_is_seen() {
    let d = ledger("wh1");
    let mut w = FileStore::open(&d).unwrap().into_warm().unwrap();
    w.release();
    assert_eq!(w.resume(), Ok(true), "control: nothing changed");
    w.release();
    std::fs::write(d.join("ledger.id"), "not a header").unwrap();
    assert!(
        FileStore::open_read_only(&d).is_err(),
        "control: no full open reads it"
    );
    assert_eq!(w.resume(), Ok(false));
}
