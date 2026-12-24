//! Checkpoint v3 in the store, read side: a ledger may carry a header `ledger.id` (strict JSON: log_id, role, format 3) and v3
//! checkpoint lines that sign that log id and role. The header is only a label: every v3 line must name the same log id and role,
//! a v3 line needs a header, nothing older than v3 may follow a v3 line, and the first v3 line continues the v2 chain. Each test
//! first opens a sound v3 ledger, then breaks one thing. Fixed test seeds; synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::anchor::{sign_v2, sign_v3, CheckpointV2, CheckpointV3};
use entropa_core::merkle::{self, Hash};
use entropa_core::transparency_log::TransparencyLog;
use entropa_core::Probe;
use entropa_ledger::{FileStore, LedgerStore};
use std::path::{Path, PathBuf};

const LOG: Hash = [0x3c; 32];
const OTHER: Hash = [0x4d; 32];

fn probe() -> Probe {
    Probe::from_signing_key_hex(&hex::encode([6u8; 32])).unwrap()
}
static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn dir(tag: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "store-v3-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn rec(i: usize) -> Vec<u8> {
    format!("record-{i}").into_bytes()
}
fn root(n: usize) -> Hash {
    merkle::root(
        &(0..n)
            .map(|i| merkle::leaf_hash(&rec(i)))
            .collect::<Vec<_>>(),
    )
    .unwrap()
}
fn v3(log: &Hash, role: &str, counter: u64, prev: &Hash, n: usize, ts: u64) -> CheckpointV3 {
    sign_v3(&probe(), log, role, counter, prev, &root(n), n, ts).unwrap()
}
fn v2(counter: u64, prev: &Hash, n: usize, ts: u64) -> CheckpointV2 {
    sign_v2(&probe(), counter, prev, &root(n), n, ts).unwrap()
}
fn line<T>(cp: &T) -> String
where
    T: Lined,
{
    cp.text()
}
/// The checkpoint's line as the store writes it.
trait Lined {
    fn text(&self) -> String;
}
impl Lined for CheckpointV3 {
    fn text(&self) -> String {
        serde_json::to_string(self).unwrap()
    }
}
impl Lined for CheckpointV2 {
    fn text(&self) -> String {
        serde_json::to_string(self).unwrap()
    }
}
impl Lined for entropa_core::transparency_log::Checkpoint {
    fn text(&self) -> String {
        serde_json::to_string(self).unwrap()
    }
}
/// A ledger of `n` records with these checkpoint lines and this header text (none when `None`).
fn ledger(tag: &str, n: usize, header: Option<&str>, lines: &[String]) -> PathBuf {
    let d = dir(tag);
    {
        let mut s = FileStore::open(&d).unwrap();
        for i in 0..n {
            s.append(&rec(i)).unwrap();
        }
    }
    let mut text = String::new();
    for l in lines {
        text.push_str(l);
        text.push('\n');
    }
    std::fs::write(d.join("checkpoints.log"), text).unwrap();
    if let Some(h) = header {
        std::fs::write(d.join("ledger.id"), h).unwrap();
    }
    d
}
fn header(log: &Hash, role: &str) -> String {
    format!(
        r#"{{"log_id":"{}","role":"{role}","format":3}}"#,
        hex::encode(log)
    )
}
fn opens(d: &Path) -> bool {
    FileStore::open_read_only(d).is_ok()
}
/// Two v3 checkpoints of LOG/"decisions" over 3 then 5 records.
fn two_v3() -> (CheckpointV3, CheckpointV3) {
    let a = v3(&LOG, "decisions", 1, &[0; 32], 3, 100);
    let b = v3(&LOG, "decisions", 2, &a.chain_digest(), 5, 200);
    (a, b)
}
fn sound(tag: &str) -> PathBuf {
    let (a, b) = two_v3();
    ledger(
        tag,
        5,
        Some(&header(&LOG, "decisions")),
        &[line(&a), line(&b)],
    )
}

#[test]
fn h1_a_v3_ledger_with_its_header_opens_and_shows_its_checkpoints() {
    let d = sound("h1");
    let s = FileStore::open_read_only(&d);
    assert!(s.is_ok(), "a sound v3 ledger is refused: {:?}", s.err());
    let s = s.unwrap();
    let view = s.checkpoints();
    let (_, b) = two_v3();
    assert_eq!(view.len(), 2);
    assert_eq!(
        (view[1].size, view[1].root, view[1].timestamp),
        (5, b.root, 200)
    );
}

#[test]
fn h2_the_first_v3_checkpoint_continues_the_v2_chain() {
    let first = v2(1, &[0; 32], 2, 50);
    let join = v3(&LOG, "decisions", 2, &first.chain_digest(), 4, 60);
    let d = ledger(
        "h2",
        4,
        Some(&header(&LOG, "decisions")),
        &[line(&first), line(&join)],
    );
    assert!(
        opens(&d),
        "a v3 checkpoint continuing a v2 chain is refused"
    );
    let bad_counter = v3(&LOG, "decisions", 3, &first.chain_digest(), 4, 60);
    let d = ledger(
        "h2c",
        4,
        Some(&header(&LOG, "decisions")),
        &[line(&first), line(&bad_counter)],
    );
    assert!(
        !opens(&d),
        "a v3 counter that skips one at the join is accepted"
    );
    let bad_prev = v3(&LOG, "decisions", 2, &[0; 32], 4, 60);
    let d = ledger(
        "h2p",
        4,
        Some(&header(&LOG, "decisions")),
        &[line(&first), line(&bad_prev)],
    );
    assert!(
        !opens(&d),
        "a v3 checkpoint that does not link to the last v2 one is accepted"
    );
}

#[test]
fn h3_nothing_older_than_v3_may_follow_a_v3_checkpoint() {
    assert!(opens(&sound("h3")), "a sound v3 ledger is refused");
    let (a, _) = two_v3();
    let after_v2 = v2(2, &a.chain_digest(), 5, 200);
    let d = ledger(
        "h3v2",
        5,
        Some(&header(&LOG, "decisions")),
        &[line(&a), line(&after_v2)],
    );
    assert!(
        !opens(&d),
        "a v2 checkpoint after a v3 one is accepted (downgrade)"
    );
    let mut log = TransparencyLog::new();
    for i in 0..5 {
        log.append(&rec(i));
    }
    let after_v1 = log.checkpoint(&probe(), 200);
    let d = ledger(
        "h3v1",
        5,
        Some(&header(&LOG, "decisions")),
        &[line(&a), line(&after_v1)],
    );
    assert!(
        !opens(&d),
        "a v1 checkpoint after a v3 one is accepted (downgrade)"
    );
    // the writer refuses the same
    let w = FileStore::open(&ledger(
        "h3w",
        5,
        Some(&header(&LOG, "decisions")),
        &[line(&a)],
    ));
    assert!(
        w.is_ok(),
        "the writer cannot open a sound v3 ledger: {:?}",
        w.as_ref().err()
    );
    let Ok(mut w) = w else { return };
    assert!(
        w.put_checkpoint_v2(&after_v2).is_err(),
        "the writer appends a v2 checkpoint after a v3 one"
    );
    assert!(
        w.put_checkpoint(&after_v1).is_err(),
        "the writer appends a v1 checkpoint after a v3 one"
    );
}

#[test]
fn h4_v3_lines_without_the_header_are_refused() {
    assert!(opens(&sound("h4")), "a sound v3 ledger is refused");
    let (a, b) = two_v3();
    let d = ledger("h4x", 5, None, &[line(&a), line(&b)]);
    assert!(!opens(&d), "v3 lines with the header removed are accepted");
}

/// The header is only a label: the signed lines name the log, so a header edited alone never matches them.
#[test]
fn h5_a_header_edited_to_another_log_id_or_role_is_refused() {
    assert!(opens(&sound("h5")), "a sound v3 ledger is refused");
    let (a, b) = two_v3();
    for (tag, h) in [
        ("h5l", header(&OTHER, "decisions")),
        ("h5r", header(&LOG, "evidence")),
    ] {
        let d = ledger(tag, 5, Some(&h), &[line(&a), line(&b)]);
        assert!(!opens(&d), "a header edited to {h} is accepted");
    }
}

#[test]
fn h6_a_header_of_another_format_is_refused() {
    assert!(opens(&sound("h6")), "a sound v3 ledger is refused");
    let (a, b) = two_v3();
    let hex = hex::encode(LOG);
    for h in [
        format!(r#"{{"log_id":"{hex}","role":"decisions","format":2}}"#),
        format!(r#"{{"log_id":"{hex}","role":"decisions","format":"3"}}"#),
        format!(r#"{{"log_id":"{hex}","role":"decisions"}}"#),
    ] {
        let d = ledger("h6x", 5, Some(&h), &[line(&a), line(&b)]);
        assert!(!opens(&d), "a header {h} is accepted with v3 lines");
    }
}

#[test]
fn h7_a_header_that_is_not_the_strict_shape_is_refused() {
    assert!(opens(&sound("h7")), "a sound v3 ledger is refused");
    let (a, b) = two_v3();
    let hex = hex::encode(LOG);
    let bad = [
        format!(r#"{{"log_id":"{hex}","log_id":"{hex}","role":"decisions","format":3}}"#),
        format!(r#"{{"log_id":"{hex}","role":"decisions","format":3,"note":"x"}}"#),
        format!(
            r#"{{"log_id":"{}","role":"decisions","format":3}}"#,
            hex.to_uppercase()
        ),
        format!(
            r#"{{"log_id":"{}","role":"decisions","format":3}}"#,
            &hex[..62]
        ),
        format!(r#"{{"log_id":"{hex}","role":"Decisions","format":3}}"#),
        format!(r#"{{"log_id":"{hex}","role":"decisions","format":3}} trailing"#),
        r#"["not","an","object"]"#.to_string(),
        String::new(),
    ];
    for h in bad {
        let d = ledger("h7x", 5, Some(&h), &[line(&a), line(&b)]);
        assert!(!opens(&d), "a header {h:?} is accepted");
    }
    // a damaged header is refused even before any v3 line is written (a ledger between migration steps)
    let first = v2(1, &[0; 32], 2, 50);
    let d = ledger("h7v2", 2, Some("{\"log_id\":"), &[line(&first)]);
    assert!(!opens(&d), "a damaged header next to v2 lines is accepted");
    let d = ledger("h7ok", 2, Some(&header(&LOG, "decisions")), &[line(&first)]);
    assert!(
        opens(&d),
        "a sound header next to v2 lines (before the first v3 one) is refused"
    );
}

#[test]
fn h8_a_v3_line_that_is_not_the_closed_shape_is_refused() {
    assert!(opens(&sound("h8")), "a sound v3 ledger is refused");
    let (a, b) = two_v3();
    let good = line(&b);
    let bad = [
        good.replacen('{', r#"{"role":"decisions","#, 1),
        good.replacen('{', r#"{"note":"x","#, 1),
        good.replace(&hex::encode(LOG), &hex::encode(LOG).to_uppercase()),
        good.replace(r#""role":"decisions""#, r#""role":"Decisions""#),
    ];
    for l in bad {
        let d = ledger(
            "h8x",
            5,
            Some(&header(&LOG, "decisions")),
            &[line(&a), l.clone()],
        );
        assert!(!opens(&d), "a v3 line {l} is accepted");
    }
}

#[test]
fn h9_another_ledgers_v3_checkpoint_is_refused() {
    assert!(opens(&sound("h9")), "a sound v3 ledger is refused");
    let (a, _) = two_v3();
    // validly signed by the same key, but for another log id (or role)
    for foreign in [
        v3(&OTHER, "decisions", 2, &a.chain_digest(), 5, 200),
        v3(&LOG, "evidence", 2, &a.chain_digest(), 5, 200),
    ] {
        let d = ledger(
            "h9x",
            5,
            Some(&header(&LOG, "decisions")),
            &[line(&a), line(&foreign)],
        );
        assert!(
            !opens(&d),
            "another ledger's checkpoint {} {} is accepted",
            hex::encode(foreign.log_id),
            foreign.role
        );
    }
}
