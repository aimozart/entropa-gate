//! Keeping a witness's statement never moves its state backwards: a reply for a smaller size than the one kept is stale and
//! is dropped; one for the same size and root is already kept; one for the same size with another root is the witness
//! contradicting itself and is refused, keeping what was kept; one under another key than the one kept is refused. In
//! each case nothing is appended. Synthetic values only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_platinum::{write_back, WitnessReply};
use std::path::{Path, PathBuf};

/// Makes every temporary directory name of this process unique, also for two calls in one clock tick.
static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn ledger(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "wwb-{tag}-{}-{nanos}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

const BASE: &str = "http://127.0.0.1:9";

fn reply(size: usize, root: &str, pubkey: &str) -> WitnessReply {
    WitnessReply {
        base: BASE.into(),
        pubkey: pubkey.into(),
        size,
        root: root.into(),
        statement: format!("{{\"synthetic\":\"{size}-{root}\"}}"),
    }
}

fn lines(l: &Path) -> usize {
    std::fs::read_to_string(l.join("witness-statements.jsonl"))
        .unwrap_or_default()
        .lines()
        .count()
}
fn state(l: &Path) -> String {
    std::fs::read_to_string(l.join("witness-state.json")).unwrap()
}

/// A ledger directory where the witness's statement for size 5 (root aa..) under key k1 is kept.
fn kept_at_5(tag: &str) -> PathBuf {
    let l = ledger(tag);
    let r = write_back(&l, &[reply(5, &"aa".repeat(32), "k1")]);
    assert!(r[0].is_ok(), "{r:?}");
    assert_eq!(lines(&l), 1);
    l
}

fn unchanged(l: &Path, tag: &str) {
    assert_eq!(lines(l), 1, "{tag}: a statement was appended");
    let s = state(l);
    assert!(s.contains("\"size\":5"), "{tag}: the state moved: {s}");
    assert!(
        s.contains(&"aa".repeat(32)),
        "{tag}: the kept root is not in the state: {s}"
    );
    assert!(s.contains("\"k1\""), "{tag}: the kept key changed: {s}");
}

#[test]
fn ws3_a_reply_for_a_smaller_size_than_kept_is_stale_and_dropped() {
    let l = kept_at_5("ws3");
    let r = write_back(&l, &[reply(3, &"bb".repeat(32), "k1")]);
    assert!(r[0].is_err(), "a stale reply was kept: {r:?}");
    unchanged(&l, "ws3");
}

#[test]
fn ws3b_a_reply_for_the_size_and_root_kept_appends_nothing() {
    let l = kept_at_5("ws3b");
    let _ = write_back(&l, &[reply(5, &"aa".repeat(32), "k1")]);
    unchanged(&l, "ws3b");
}

#[test]
fn ws3c_a_reply_under_another_key_than_kept_is_refused() {
    let l = kept_at_5("ws3c");
    let r = write_back(&l, &[reply(7, &"cc".repeat(32), "k2")]);
    assert!(
        r[0].is_err(),
        "a reply under another witness key was kept: {r:?}"
    );
    unchanged(&l, "ws3c");
}

#[test]
fn ws5_a_reply_for_the_same_size_and_another_root_is_refused_as_equivocation() {
    let l = kept_at_5("ws5");
    let r = write_back(&l, &[reply(5, &"dd".repeat(32), "k1")]);
    let e = r[0]
        .as_ref()
        .expect_err("a contradicting statement was kept");
    assert!(e.contains("equivocation"), "{e}");
    unchanged(&l, "ws5");
}

#[test]
fn ws3d_a_reply_for_a_larger_size_is_kept() {
    let l = kept_at_5("ws3d");
    let r = write_back(&l, &[reply(8, &"ee".repeat(32), "k1")]);
    assert!(r[0].is_ok(), "{r:?}");
    assert_eq!(lines(&l), 2);
    assert!(state(&l).contains("\"size\":8"), "{}", state(&l));
}
