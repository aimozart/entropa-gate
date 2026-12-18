//! Appends in one process may skip re-reading the whole ledger, but a ledger changed behind the writer's back is still refused:
//! at a process's first append always, at the next append when a file's length, identity, modification time or last line
//! changed, and at the latest at the K-th append after the last full check (K = 1000) when an older line was edited in place
//! to the same length and the modification time was put back. A verify is always a full read, and the append after it is
//! checked in full again. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_ledger::Kind;
use entropa_nodecore::{append, decision_fields, verify_ledger, NodeError};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

/// The number of appends after which an append checks the whole ledger again (the decision says: start at 1000).
const K: u64 = 1000;

static SEQ: AtomicU32 = AtomicU32::new(0);

fn dir(tag: &str) -> PathBuf {
    let k = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("nodecore-warm-{tag}-{}-{k}", std::process::id()));
    fs::create_dir_all(&d).unwrap();
    d
}
fn probe() -> Probe {
    Probe::from_signing_key_hex(&format!("{:02x}", 15u8).repeat(32)).unwrap()
}
fn req(n: u64) -> String {
    format!(
        r#"{{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic warm question {n}","output":"SELECT {n}","run_id":"run-warm-{n}","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":{n},"output_tokens":4,"cost_micro_usd":9,"ts":{}}}"#,
        1_800_000_000 + n
    )
}
fn append_one(d: &Path, n: u64) -> Result<u64, NodeError> {
    let p = probe();
    append(d, "ledger", &p, &decision_fields(&req(n), &p.pubkey_hex())?).map(|r| r.index)
}
fn ok_kind(k: Kind) -> bool {
    k == Kind::PlatinumDecision
}
fn verify(d: &Path) -> Result<String, NodeError> {
    verify_ledger(d, "ledger", ok_kind, &probe().pubkey_hex())
}
fn records(d: &Path) -> PathBuf {
    d.join("ledger").join("records.log")
}
fn mtime(p: &Path) -> std::time::SystemTime {
    fs::metadata(p).unwrap().modified().unwrap()
}
fn put_mtime_back(p: &Path, t: std::time::SystemTime) {
    fs::OpenOptions::new()
        .write(true)
        .open(p)
        .unwrap()
        .set_modified(t)
        .unwrap();
    assert_eq!(mtime(p), t);
}
/// Flip one hex digit of record line `i` in place (same length), keeping the file's modification time.
fn edit_line_in_place(d: &Path, i: usize) {
    let p = records(d);
    let t = mtime(&p);
    let mut text = fs::read_to_string(&p).unwrap();
    let start: usize = text.split_inclusive('\n').take(i).map(str::len).sum();
    let pos = start + 10;
    let c = &text[pos..pos + 1];
    let new = if c == "0" { "1" } else { "0" };
    text.replace_range(pos..pos + 1, new);
    fs::OpenOptions::new()
        .write(true)
        .open(&p)
        .and_then(|mut f| std::io::Write::write_all(&mut f, text.as_bytes()))
        .unwrap();
    put_mtime_back(&p, t);
}
fn refused(r: &Result<u64, NodeError>) -> bool {
    matches!(r, Err(NodeError::Store(..)))
}

#[test]
fn w1_a_ledger_edited_before_a_process_first_append_is_refused_at_that_append() {
    let d = dir("w1");
    for n in 0..5 {
        append_one(&d, n).unwrap();
    }
    // a fresh directory key: nothing of this ledger is remembered for it in this process
    let moved = dir("w1-moved");
    fs::remove_dir(&moved).unwrap();
    fs::rename(&d, &moved).unwrap();
    edit_line_in_place(&moved, 1);
    assert!(
        refused(&append_one(&moved, 5)),
        "the first append on an edited ledger was taken"
    );
}

#[test]
fn w2_an_older_line_edited_in_place_with_its_time_put_back_is_refused_by_the_kth_append() {
    let d = dir("w2");
    append_one(&d, 0).unwrap();
    append_one(&d, 1).unwrap();
    edit_line_in_place(&d, 0);
    let mut taken = 0u64;
    let mut refused_at = None;
    for n in 2..2 + K + 1 {
        let r = append_one(&d, n);
        if refused(&r) {
            refused_at = Some(n - 1);
            break;
        }
        r.unwrap();
        taken += 1;
    }
    let at = refused_at
        .unwrap_or_else(|| panic!("{taken} appends were taken after the edit and none refused"));
    assert!(
        at <= K,
        "refused only at append {at} after the edit, later than the K-th ({K})"
    );
    // once refused, it stays refused
    assert!(refused(&append_one(&d, 9_999)));
    assert!(verify(&d).is_err());
}

#[test]
fn w3_the_last_record_line_edited_in_place_is_refused_at_the_next_append() {
    let d = dir("w3");
    for n in 0..4 {
        append_one(&d, n).unwrap();
    }
    edit_line_in_place(&d, 3);
    assert!(refused(&append_one(&d, 4)));
}

#[test]
fn w4_a_records_file_replaced_by_an_edited_copy_of_the_same_length_and_time_is_refused_at_the_next_append(
) {
    let d = dir("w4");
    for n in 0..4 {
        append_one(&d, n).unwrap();
    }
    let p = records(&d);
    let t = mtime(&p);
    let mut text = fs::read_to_string(&p).unwrap();
    let pos = 20;
    let new = if &text[pos..pos + 1] == "0" { "1" } else { "0" };
    text.replace_range(pos..pos + 1, new);
    let copy = d.join("ledger").join("records.log.copy");
    fs::write(&copy, &text).unwrap();
    fs::rename(&copy, &p).unwrap();
    put_mtime_back(&p, t);
    assert!(refused(&append_one(&d, 4)));
}

#[test]
fn w5_a_line_removed_from_the_end_is_refused_or_repaired_at_the_next_append_never_built_on() {
    let d = dir("w5");
    for n in 0..4 {
        append_one(&d, n).unwrap();
    }
    // the last checkpoint line removed: the store no longer matches what this process wrote
    let cp = d.join("ledger").join("checkpoints.log");
    let text = fs::read_to_string(&cp).unwrap();
    let keep: String = text.lines().take(3).map(|l| format!("{l}\n")).collect();
    fs::write(&cp, keep).unwrap();
    // the full open now sees a record no checkpoint covers and sets it aside; the append lands at index 3, not 4
    let i = append_one(&d, 4).unwrap();
    assert_eq!(i, 3);
    let v = verify(&d).unwrap();
    assert!(v.starts_with("OK records=4 "), "{v}");
}

#[test]
fn w6_after_a_verify_the_next_append_checks_the_whole_ledger() {
    let d = dir("w6");
    append_one(&d, 0).unwrap();
    append_one(&d, 1).unwrap();
    edit_line_in_place(&d, 0);
    // the verify reads everything and refuses ...
    assert!(verify(&d).is_err());
    // ... and the next append is a full check again, so it refuses too
    assert!(refused(&append_one(&d, 2)));
}

#[test]
fn w7_more_than_k_appends_in_one_process_keep_a_ledger_that_verifies() {
    let n = K + 50;
    let d = dir("w7");
    for i in 0..n {
        assert_eq!(append_one(&d, i).unwrap(), i);
    }
    let v = verify(&d).unwrap();
    assert!(
        v.starts_with(&format!("OK records={n} checkpoints={n}")),
        "{v}"
    );
}
