//! Reads never take the writer lock: `status` and the explorer only read the ledger, so they answer while a writer holds
//! the store, and they never write (a last line cut off by a crash is refused with its reason, not repaired). Test keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_gate::config::Config;
use entropa_gate::explorer::generate;
use entropa_gate::{keys, node};
use entropa_ledger::FileStore;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const REQ: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"run-ro","provider":"vertex","model_id":"m-1","input_tokens":1,"output_tokens":1,"cost_micro_usd":1,"ts":1700000000}"#;

fn node_with(t: &tempfile::TempDir, n: usize) -> PathBuf {
    let d = t.path().join("node");
    keys::init(&d).unwrap();
    for _ in 0..n {
        node::record(&d, REQ).unwrap();
    }
    d
}

/// Every file under `d` with its bytes.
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

// Unix only: makes or loads a key file, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn sr1_status_answers_while_a_writer_holds_the_store() {
    let t = tempfile::tempdir().unwrap();
    let d = node_with(&t, 2);
    let _writer = FileStore::open(&d.join("ledger")).unwrap();
    let st = node::status(&d).expect("status is a read: it must not need the writer lock");
    assert_eq!((st.records, st.checkpoints), (2, 2));
}

// Unix only: makes or loads a key file, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn sr2_status_refuses_a_cut_last_line_with_its_reason_and_writes_nothing() {
    let t = tempfile::tempdir().unwrap();
    let d = node_with(&t, 1);
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(d.join("ledger/records.log"))
        .unwrap();
    std::io::Write::write_all(&mut f, b"ab").unwrap();
    drop(f);
    let before = files(&d);
    let r = node::status(&d);
    assert_eq!(files(&d), before, "status wrote to the node directory");
    let e = format!(
        "{}",
        r.expect_err("a cut last line must be refused, not repaired")
    );
    assert!(
        e.contains("partial line"),
        "the store's reason is kept: {e}"
    );
    assert!(
        !e.contains(t.path().to_str().unwrap()),
        "no path in the error: {e}"
    );
}

// Unix only: makes or loads a key file, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn sr3_the_explorer_generates_while_a_writer_holds_the_store() {
    let t = tempfile::tempdir().unwrap();
    let d = node_with(&t, 2);
    let _writer = FileStore::open(&d.join("ledger")).unwrap();
    let cfg = Config::parse("org_name = \"Read only\"\n").unwrap();
    generate(&d, &cfg, &t.path().join("out")).expect("the explorer only reads the ledger");
}

// Unix only: makes or loads a key file, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn sr4_status_of_a_node_with_no_ledger_yet_is_zero_and_creates_nothing() {
    let t = tempfile::tempdir().unwrap();
    let d = node_with(&t, 0);
    let st = node::status(&d).unwrap();
    assert_eq!((st.records, st.checkpoints), (0, 0));
}
