//! What the reader's verify command can and cannot see when records are taken away. A record removed from the MIDDLE breaks the
//! checkpoints that cover it and is refused. A ledger cut back to an earlier checkpoint (its last records and the checkpoints
//! after them removed) is a shorter ledger that verifies: the verdict names how many records it checked, and only a kept root
//! (an earlier verdict's record count and checkpoint, or a witness's statement) shows that records are missing. This test pins
//! that behaviour so the documents that describe it cannot drift. Synthetic data and a fixed throwaway key only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn scratch(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cb-{tag}-{}-{n}", std::process::id()))
}

fn ledger(d: &Path, n: u64) -> String {
    std::fs::create_dir_all(d.join("evidence-ledger")).unwrap();
    let p = Probe::from_signing_key_hex(&"0b".repeat(32)).unwrap();
    let pk = p.pubkey_hex();
    for i in 0..n {
        let req = format!(
            r#"{{"kind":"evidence.policy","label":"policy_verdict","decision":"allow","reason":"within_limits","control":"hitrust_01_access_control","total":1,"passed":1,"flagged":0,"detail":"d{i}","run_id":"{i:064x}","ts":{}}}"#,
            1_800_000_000 + i
        );
        let f = entropa_nodecore::evidence_event(&req, &pk).unwrap();
        entropa_nodecore::append(d, "evidence-ledger", &p, &f).unwrap();
    }
    pk
}

fn verify(d: &Path, pk: &str) -> (bool, String) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-mockview"))
        .arg("verify")
        .arg(d)
        .arg(pk)
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    (o.status.success(), out)
}

/// Keep the first `keep` lines of a ledger file.
fn keep_lines(f: &Path, keep: usize) {
    let t = std::fs::read_to_string(f).unwrap();
    let kept: String = t.lines().take(keep).map(|l| format!("{l}\n")).collect();
    std::fs::write(f, kept).unwrap();
}

#[test]
fn cb1_a_ledger_cut_back_to_an_earlier_checkpoint_verifies_with_fewer_records() {
    let d = scratch("cb1");
    let pk = ledger(&d, 5);
    let (ok, out) = verify(&d, &pk);
    assert!(ok, "{out}");
    assert!(out.starts_with("OK records=5 checkpoints=5\n"), "{out}");
    // the last two records and the two checkpoints that cover them are removed
    let l = d.join("evidence-ledger");
    keep_lines(&l.join("records.log"), 3);
    keep_lines(&l.join("checkpoints.log"), 3);
    let (ok, out) = verify(&d, &pk);
    assert!(ok, "a cut-back ledger is a shorter valid ledger: {out}");
    assert!(out.starts_with("OK records=3 checkpoints=3\n"), "{out}");
}

#[test]
fn cb2_records_removed_without_their_checkpoints_are_refused() {
    // the last two records removed, every checkpoint kept: the checkpoints no longer match
    let d = scratch("cb2");
    let pk = ledger(&d, 5);
    keep_lines(&d.join("evidence-ledger").join("records.log"), 3);
    let (ok, out) = verify(&d, &pk);
    assert!(!ok, "{out}");
}
