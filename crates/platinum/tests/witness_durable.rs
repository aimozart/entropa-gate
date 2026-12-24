//! Keeping a witness statement is durable: the witness state file is replaced whole (written under another name, synced,
//! renamed over the old one, the directory synced), so a crash can never leave it cut or empty; the kept-statements line is
//! synced, and a new statements file has its name made durable. A failed directory sync refuses the statement. No power-loss
//! rig exists: the ledger's test seam records the syncs. Synthetic values only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_ledger::durable::seam;
use entropa_platinum::{write_back, WitnessReply};
use std::path::{Path, PathBuf};

static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn ledger(tag: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "wdur-{tag}-{}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn reply(size: usize, root: &str) -> WitnessReply {
    WitnessReply {
        base: "http://127.0.0.1:9".into(),
        pubkey: "k1".into(),
        size,
        root: root.into(),
        statement: format!("{{\"synthetic\":\"{size}-{root}\"}}"),
    }
}
fn names(d: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(d)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    v.sort();
    v
}

#[test]
fn wd1_the_state_file_is_replaced_whole_never_rewritten_in_place() {
    let l = ledger("wd1");
    assert!(write_back(&l, &[reply(3, &"aa".repeat(32))])[0].is_ok());
    let old = std::fs::read(l.join("witness-state.json")).unwrap();
    // a second name for the state file as it is now: an in-place rewrite would change what it shows
    std::fs::hard_link(l.join("witness-state.json"), l.join("held-old-state")).unwrap();
    let r0 = seam::renames();
    assert!(write_back(&l, &[reply(5, &"bb".repeat(32))])[0].is_ok());
    assert_eq!(
        std::fs::read(l.join("held-old-state")).unwrap(),
        old,
        "the state file was rewritten in place (a crash could leave it cut)"
    );
    assert_eq!(
        seam::renames() - r0,
        1,
        "the new state was not renamed into place"
    );
    let now = std::fs::read_to_string(l.join("witness-state.json")).unwrap();
    assert!(now.contains("\"size\":5"), "{now}");
    assert!(
        names(&l).iter().all(|n| !n.contains(".tmp")),
        "a temporary file was left behind: {:?}",
        names(&l)
    );
}

#[test]
fn wd2_keeping_a_statement_syncs_the_line_the_state_and_the_directory() {
    let l = ledger("wd2");
    let (c0, s0) = (seam::count(), seam::data_syncs());
    assert!(write_back(&l, &[reply(3, &"aa".repeat(32))])[0].is_ok());
    // a new statements file (its name), and the state renamed into place: two directory syncs
    assert_eq!(seam::count() - c0, 2, "the new names are not made durable");
    assert!(
        seam::data_syncs() - s0 >= 2,
        "the statement line and the state are not both synced"
    );
    let (c1, s1) = (seam::count(), seam::data_syncs());
    assert!(write_back(&l, &[reply(5, &"bb".repeat(32))])[0].is_ok());
    assert_eq!(
        seam::count() - c1,
        1,
        "a later statement: only the state rename needs a directory sync"
    );
    assert!(seam::data_syncs() - s1 >= 2);
}

#[test]
fn wd3_a_failed_directory_sync_refuses_the_statement() {
    let l = ledger("wd3");
    seam::fail_next();
    assert!(
        write_back(&l, &[reply(3, &"aa".repeat(32))])[0].is_err(),
        "a statement was kept though its files may not be durable"
    );
}
