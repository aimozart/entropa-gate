//! Reads never take the writer lock: building an export and planning a witness sync only read the ledger, so they work
//! while a writer holds the store, and they never write (a last line cut off by a crash is refused, not repaired).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_ledger::FileStore;
use entropa_platinum::{export_built, init, log_with, node_signer, plan_sync, verify_with};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn tmp(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "ro-{name}-{}-{nanos}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ))
}

const DEC: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"run-ro","provider":"vertex","model_id":"m-1","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;

/// A node with `n` decisions; returns its directory and public key.
fn node(name: &str, n: usize) -> (PathBuf, String) {
    let d = tmp(name);
    init(&d).unwrap();
    let signer = node_signer(&d).unwrap();
    for _ in 0..n {
        log_with(&d, &*signer, DEC).unwrap();
    }
    let pk = signer.pubkey_hex();
    (d, pk)
}

fn files(d: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut m = BTreeMap::new();
    for e in std::fs::read_dir(d).unwrap().filter_map(Result::ok) {
        let p = e.path();
        if p.is_dir() {
            m.extend(files(&p));
        } else {
            m.insert(p.clone(), std::fs::read(&p).unwrap());
        }
    }
    m
}

fn cut_last_line(d: &Path) {
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(d.join("ledger/records.log"))
        .unwrap();
    std::io::Write::write_all(&mut f, b"ab").unwrap();
}

#[test]
fn ro1_an_export_is_built_while_a_writer_holds_the_store() {
    let (d, pk) = node("ro1", 2);
    let verified = verify_with(&d, &pk).unwrap();
    let _writer = FileStore::open(&d.join("ledger")).unwrap();
    let v = export_built(&d, "ledger", verified, &pk).expect("an export only reads the ledger");
    assert_eq!(v["records"].as_array().map(Vec::len), Some(2));
}

#[test]
fn ro2_a_witness_sync_is_planned_while_a_writer_holds_the_store() {
    let (d, _) = node("ro2", 2);
    let _writer = FileStore::open(&d.join("ledger")).unwrap();
    let plan = plan_sync(&d.join("ledger"), &["http://127.0.0.1:9/w".to_string()])
        .expect("a sync plan only reads the ledger");
    assert!(plan.is_some());
}

#[test]
fn ro3_neither_repairs_a_cut_last_line_nor_writes_anything() {
    let (d, pk) = node("ro3", 1);
    let verified = verify_with(&d, &pk).unwrap();
    cut_last_line(&d);
    let before = files(&d);
    let e = export_built(&d, "ledger", verified, &pk);
    let p = plan_sync(&d.join("ledger"), &["http://127.0.0.1:9/w".to_string()]);
    assert_eq!(files(&d), before, "a read wrote to the node directory");
    assert!(e.is_err(), "the export refuses a cut last line");
    assert!(p.is_err(), "the sync plan refuses a cut last line");
}
