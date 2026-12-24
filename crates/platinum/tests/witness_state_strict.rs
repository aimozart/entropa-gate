//! The kept witness state is the witnesses' memory against rollback (each witness's key, the size and the root it last signed):
//! a missing file is an empty state (a new ledger), but an existing file that is empty, cut, not JSON, of the wrong shape, or
//! with an entry or a field of the wrong type is refused by every reader (write_back and plan_sync), with a closed text, and
//! is left exactly as it is: nothing is written next to it and it is never repaired or replaced. An entry with a field this
//! version does not know is read (unknown fields are ignored, as before). Synthetic values only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::transparency_log::TransparencyLog;
use entropa_core::Probe;
use entropa_ledger::{FileStore, LedgerStore};
use entropa_platinum::{plan_sync, write_back, WitnessReply};
use std::path::{Path, PathBuf};

static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
const BASE: &str = "http://127.0.0.1:9";

/// A ledger directory with one record and a checkpoint (so plan_sync reads the state).
fn ledger(tag: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "wstrict-{tag}-{}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    let mut s = FileStore::open(&d).unwrap();
    s.append(b"record-0").unwrap();
    let mut log = TransparencyLog::new();
    log.append(b"record-0");
    let k = Probe::from_signing_key_hex(&hex::encode([4u8; 32])).unwrap();
    s.put_checkpoint(&log.checkpoint(&k, 100)).unwrap();
    d
}
fn reply(size: usize) -> WitnessReply {
    WitnessReply {
        base: BASE.into(),
        pubkey: "k1".into(),
        size,
        root: "aa".repeat(32),
        statement: format!("{{\"synthetic\":{size}}}"),
    }
}
fn snapshot(d: &Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(d)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().to_string_lossy().to_string(),
                std::fs::read(e.path()).unwrap_or_default(),
            )
        })
        .filter(|(n, _)| n != ".lock")
        .collect();
    v.sort();
    v
}

const BAD: &[(&str, &str)] = &[
    ("empty", ""),
    ("cut", "{\"http://127.0.0.1:9\":{\"pubkey\":\"k1\",\"si"),
    ("not json", "not json"),
    ("array", "[]"),
    ("string", "\"state\""),
    ("number", "5"),
    ("null", "null"),
    ("entry not an object", "{\"http://127.0.0.1:9\":\"k1\"}"),
    (
        "pubkey not text",
        "{\"http://127.0.0.1:9\":{\"pubkey\":5,\"size\":3}}",
    ),
    (
        "size not a number",
        "{\"http://127.0.0.1:9\":{\"pubkey\":\"k1\",\"size\":\"3\"}}",
    ),
    (
        "size negative",
        "{\"http://127.0.0.1:9\":{\"pubkey\":\"k1\",\"size\":-3}}",
    ),
    (
        "root not text",
        "{\"http://127.0.0.1:9\":{\"pubkey\":\"k1\",\"size\":3,\"root\":7}}",
    ),
    ("pubkey missing", "{\"http://127.0.0.1:9\":{\"size\":3}}"),
    (
        "size missing",
        "{\"http://127.0.0.1:9\":{\"pubkey\":\"k1\"}}",
    ),
];

#[test]
fn ws1_a_damaged_state_file_refuses_write_back_and_is_left_untouched() {
    for (name, text) in BAD {
        let l = ledger("ws1");
        std::fs::write(l.join("witness-state.json"), text).unwrap();
        let before = snapshot(&l);
        let r = write_back(&l, &[reply(1)]);
        let e = r[0].as_ref().err().unwrap_or_else(|| {
            panic!("{name}: a damaged state was read as empty and the reply kept")
        });
        assert_eq!(e, "the kept witness state cannot be read", "{name}");
        assert_eq!(snapshot(&l), before, "{name}: files changed");
    }
}

#[test]
fn ws2_a_damaged_state_file_refuses_plan_sync() {
    for (name, text) in BAD {
        let l = ledger("ws2");
        std::fs::write(l.join("witness-state.json"), text).unwrap();
        let before = snapshot(&l);
        let r = plan_sync(&l, &[BASE.to_string()]);
        assert_eq!(
            r.err().as_deref(),
            Some("the kept witness state cannot be read"),
            "{name}: a damaged state was read as empty"
        );
        assert_eq!(snapshot(&l), before, "{name}: files changed");
    }
}

#[test]
fn ws3_controls_a_missing_a_valid_and_an_extra_field_state_are_read() {
    // missing: an empty state, the reply is kept
    let l = ledger("ws3a");
    assert!(write_back(&l, &[reply(1)])[0].is_ok());
    assert!(plan_sync(&l, &[BASE.to_string()]).unwrap().is_some());
    // valid: the kept key holds (a reply under another key is refused, as before)
    let mut other = reply(1);
    other.pubkey = "k2".into();
    assert_eq!(
        write_back(&l, &[other])[0]
            .as_ref()
            .err()
            .map(String::as_str),
        Some("witness key changed: reply refused")
    );
    // an entry with a field this version does not know: read, the field ignored
    let l = ledger("ws3b");
    std::fs::write(
        l.join("witness-state.json"),
        format!(
            "{{\"{BASE}\":{{\"pubkey\":\"k1\",\"size\":1,\"root\":\"{}\",\"later\":true}}}}",
            "aa".repeat(32)
        ),
    )
    .unwrap();
    assert!(plan_sync(&l, &[BASE.to_string()]).unwrap().is_some());
    let mut other = reply(1);
    other.pubkey = "k2".into();
    assert_eq!(
        write_back(&l, &[other])[0]
            .as_ref()
            .err()
            .map(String::as_str),
        Some("witness key changed: reply refused")
    );
    // an empty object: no witness kept yet
    let l = ledger("ws3c");
    std::fs::write(l.join("witness-state.json"), "{}").unwrap();
    assert!(write_back(&l, &[reply(1)])[0].is_ok());
}
