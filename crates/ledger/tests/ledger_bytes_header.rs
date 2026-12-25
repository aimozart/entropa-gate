//! The bytes loader (a ledger given as the bytes of its files) takes the text of `ledger.id` when the ledger has one and checks it
//! as a file store does: a v3 ledger with its header opens, one with another log id or role, no header or a header that is not in
//! its strict shape is refused. For every ledger of one corpus the two loaders give the same verdict and the same contents.
//! Fixed test seeds; synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::anchor::{sign_v2, sign_v3, CheckpointV3};
use entropa_core::merkle::{self, Hash};
use entropa_core::transparency_log::TransparencyLog;
use entropa_core::Probe;
use entropa_ledger::{FileStore, LedgerStore, MemoryStore};
use std::path::{Path, PathBuf};

const LOG: Hash = [0x3c; 32];
const OTHER: Hash = [0x4d; 32];

fn probe() -> Probe {
    Probe::from_signing_key_hex(&hex::encode([6u8; 32])).unwrap()
}
static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn dir(tag: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "bytes-header-{tag}-{}-{}",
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
fn line<T: serde_json_line::Line>(cp: &T) -> String {
    cp.line()
}
mod serde_json_line {
    pub trait Line {
        fn line(&self) -> String;
    }
    impl Line for entropa_core::anchor::CheckpointV3 {
        fn line(&self) -> String {
            serde_json::to_string(self).unwrap()
        }
    }
    impl Line for entropa_core::anchor::CheckpointV2 {
        fn line(&self) -> String {
            serde_json::to_string(self).unwrap()
        }
    }
    impl Line for entropa_core::transparency_log::Checkpoint {
        fn line(&self) -> String {
            serde_json::to_string(self).unwrap()
        }
    }
}
fn header(log: &Hash, role: &str) -> String {
    format!(
        r#"{{"log_id":"{}","role":"{role}","format":3}}"#,
        hex::encode(log)
    )
}
/// A ledger directory of `n` records with these checkpoint lines and this header text (none when `None`).
fn ledger(tag: &str, n: usize, header: Option<&str>, lines: &[String]) -> PathBuf {
    let d = dir(tag);
    {
        let mut s = FileStore::open(&d).unwrap();
        for i in 0..n {
            s.append(&rec(i)).unwrap();
        }
    }
    let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
    std::fs::write(d.join("checkpoints.log"), text).unwrap();
    if let Some(h) = header {
        std::fs::write(d.join("ledger.id"), h).unwrap();
    }
    d
}
fn read(d: &Path, f: &str) -> Vec<u8> {
    std::fs::read(d.join(f)).unwrap_or_default()
}
/// The bytes loader on the files of `d`, with the header when the directory has one.
fn bytes(d: &Path) -> Result<MemoryStore, String> {
    let h = std::fs::read(d.join("ledger.id")).ok();
    MemoryStore::from_ledger_bytes(
        &read(d, "records.log"),
        &read(d, "checkpoints.log"),
        &read(d, "witnesses.log"),
        h.as_deref(),
    )
    .map_err(|e| format!("{e:?}"))
}
fn two_v3() -> (CheckpointV3, CheckpointV3) {
    let a = v3(&LOG, "decisions", 1, &[0; 32], 3, 100);
    let b = v3(&LOG, "decisions", 2, &a.chain_digest(), 5, 200);
    (a, b)
}

#[test]
fn lb1_a_v3_ledger_given_with_its_header_opens_on_the_bytes_path() {
    let (a, b) = two_v3();
    let d = ledger(
        "lb1",
        5,
        Some(&header(&LOG, "decisions")),
        &[line(&a), line(&b)],
    );
    let s = bytes(&d);
    assert!(s.is_ok(), "{s:?}");
    assert_eq!(s.unwrap().any_checkpoints().len(), 2);
}

#[test]
fn lb2_a_v3_ledger_with_another_or_no_header_is_refused_on_the_bytes_path() {
    let (a, b) = two_v3();
    for (tag, h) in [
        ("other-id", Some(header(&OTHER, "decisions"))),
        ("other-role", Some(header(&LOG, "evidence"))),
        ("none", None),
    ] {
        let d = ledger(tag, 5, h.as_deref(), &[line(&a), line(&b)]);
        assert!(bytes(&d).is_err(), "{tag}");
    }
}

#[test]
fn lb3_a_header_not_in_its_strict_shape_is_refused_on_the_bytes_path_even_with_no_v3_line() {
    let mut log = TransparencyLog::new();
    for i in 0..3 {
        log.append(&rec(i));
    }
    let v1 = log.checkpoint(&probe(), 100);
    let good = header(&LOG, "decisions");
    for (tag, h) in [
        (
            "dup",
            good.replace(r#""format":3"#, r#""format":3,"format":3"#),
        ),
        (
            "extra",
            good.replace(r#""format":3"#, r#""format":3,"x":1"#),
        ),
        ("format2", good.replace(r#""format":3"#, r#""format":2"#)),
        (
            "upper",
            good.replace(&hex::encode(LOG), &hex::encode(LOG).to_uppercase()),
        ),
    ] {
        let d = ledger(tag, 3, Some(&h), &[line(&v1)]);
        assert!(
            FileStore::open_read_only(&d).is_err(),
            "the file store, {tag}"
        );
        assert!(bytes(&d).is_err(), "{tag}");
    }
}

#[test]
fn lp1_the_file_store_and_the_bytes_loader_give_the_same_verdict_for_every_ledger_of_the_corpus() {
    let mut log = TransparencyLog::new();
    for i in 0..3 {
        log.append(&rec(i));
    }
    let v1 = log.checkpoint(&probe(), 100);
    let v2a = sign_v2(&probe(), 1, &[0; 32], &root(3), 3, 100).unwrap();
    let (a, b) = two_v3();
    let after_v2 = v3(&LOG, "decisions", 2, &v2a.chain_digest(), 5, 200);
    let h = header(&LOG, "decisions");
    let corpus: Vec<(&str, usize, Option<String>, Vec<String>)> = vec![
        ("v1", 3, None, vec![line(&v1)]),
        ("v1-with-header", 3, Some(h.clone()), vec![line(&v1)]),
        ("v2", 3, None, vec![line(&v2a)]),
        ("v3", 5, Some(h.clone()), vec![line(&a), line(&b)]),
        (
            "v2-then-v3",
            5,
            Some(h.clone()),
            vec![line(&v2a), line(&after_v2)],
        ),
        (
            "v3-other-id",
            5,
            Some(header(&OTHER, "decisions")),
            vec![line(&a), line(&b)],
        ),
        (
            "v3-other-role",
            5,
            Some(header(&LOG, "council")),
            vec![line(&a), line(&b)],
        ),
        ("v3-no-header", 5, None, vec![line(&a), line(&b)]),
        (
            "v2-after-v3",
            5,
            Some(h.clone()),
            vec![
                line(&a),
                line(&sign_v2(&probe(), 2, &a.chain_digest(), &root(5), 5, 200).unwrap()),
            ],
        ),
        (
            "bad-header",
            3,
            Some(h.replace(r#""format":3"#, r#""format":3,"x":1"#)),
            vec![line(&v1)],
        ),
    ];
    let mut opened = 0;
    for (tag, n, h, lines) in &corpus {
        let d = ledger(tag, *n, h.as_deref(), lines);
        let file = FileStore::open_read_only(&d);
        let mem = bytes(&d);
        assert_eq!(
            file.is_ok(),
            mem.is_ok(),
            "{tag}: file {:?} bytes {:?}",
            file.as_ref().err(),
            mem.as_ref().err()
        );
        if let (Ok(f), Ok(m)) = (file, mem) {
            opened += 1;
            assert_eq!(f.len(), m.len(), "{tag}");
            assert_eq!(f.any_checkpoints(), m.any_checkpoints(), "{tag}");
        }
    }
    // the corpus holds ledgers that open, so a loader that refuses everything does not pass
    assert_eq!(opened, 5);
}
