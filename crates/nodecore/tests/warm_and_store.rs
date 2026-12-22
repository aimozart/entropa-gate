//! The warm writer and an append into a store the caller holds open share one ledger: they take turns, then the warm writer
//! appends K + 1 times in a row (so it passes the K-th append, where it checks the whole ledger again), then they take turns
//! again. Every receipt names the next record and the ledger verifies clean; the same with records a crash left without their
//! checkpoint between appends, each set aside by the next append. (Strict turns alone never reach the K-th warm append: each
//! held-store append changes the files, so the next warm append re-opens in full and starts counting again.) Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_ledger::{FileStore, Kind, LedgerStore};
use entropa_nodecore::{
    append_v2, append_v2_to, decision_fields, verify_ledger, Receipt, FULL_CHECK_EVERY,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn dir(tag: &str) -> PathBuf {
    let k = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("nodecore-turns-{tag}-{}-{k}", std::process::id()));
    fs::create_dir_all(&d).unwrap();
    d
}
fn probe() -> Probe {
    Probe::from_signing_key_hex(&format!("{:02x}", 16u8).repeat(32)).unwrap()
}
fn req(n: u64) -> String {
    format!(
        r#"{{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic turn {n}","output":"SELECT {n}","run_id":"run-turn-{n}","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":{n},"output_tokens":4,"cost_micro_usd":9,"ts":{}}}"#,
        1_800_000_000 + n
    )
}
/// How append number `n` is made: turns (warm when even, held store when odd) for the first and the last `TURNS` appends, and
/// warm for the K + 1 in between.
const TURNS: u64 = 50;
fn total() -> u64 {
    2 * TURNS + u64::from(FULL_CHECK_EVERY) + 1
}
fn warm(n: u64) -> bool {
    let in_turns = n < TURNS || n >= total() - TURNS;
    !in_turns || n.is_multiple_of(2)
}
/// Append number `n`, made as [`warm`] says.
fn turn(d: &Path, n: u64) -> Receipt {
    let p = probe();
    let f = decision_fields(&req(n), &p.pubkey_hex()).unwrap();
    if warm(n) {
        append_v2(d, "ledger", &p, &f).unwrap()
    } else {
        let mut s = FileStore::open(&d.join("ledger")).unwrap();
        append_v2_to(&mut s, &p, &f).unwrap()
    }
}
fn verify(d: &Path) -> String {
    let p = probe();
    verify_ledger(
        d,
        "ledger",
        |k| k == Kind::PlatinumDecision,
        &p.pubkey_hex(),
    )
    .unwrap()
}

#[test]
fn wt1_warm_and_held_store_appends_share_a_ledger_past_the_full_check_and_it_verifies() {
    let n = total();
    let d = dir("wt1");
    for i in 0..n {
        let r = turn(&d, i);
        assert_eq!(r.index, i, "append {i}");
        assert_eq!(r.size, i + 1, "append {i}");
        assert!(r.set_aside.is_empty(), "append {i}: {:?}", r.set_aside);
    }
    assert!(
        verify(&d).starts_with(&format!("OK records={n} ")),
        "{}",
        verify(&d)
    );
}

#[test]
fn wt2_with_crash_left_records_between_appends_each_is_set_aside_and_the_ledger_verifies() {
    let n = total();
    let d = dir("wt2");
    let (mut index, mut crashes, mut set_aside) = (0u64, 0usize, 0usize);
    for i in 0..n {
        // now and then a record is written without its checkpoint, as a crash between the record and its checkpoint leaves it
        if i % 97 == 3 || (i < TURNS && i % 7 == 3) || (i >= n - TURNS && i % 7 == 3) {
            let mut s = FileStore::open(&d.join("ledger")).unwrap();
            s.append(format!("written-but-never-acknowledged-{i}").as_bytes())
                .unwrap();
            crashes += 1;
        }
        let r = turn(&d, i);
        assert_eq!(r.index, index, "append {i}");
        assert_eq!(r.size, index + 1, "append {i}");
        set_aside += r.set_aside.len();
        index += 1;
    }
    assert!(crashes > 10);
    assert_eq!(
        set_aside, crashes,
        "every crash-left record is set aside, once"
    );
    assert!(
        verify(&d).starts_with(&format!("OK records={n} ")),
        "{}",
        verify(&d)
    );
}
