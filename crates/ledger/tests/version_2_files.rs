//! What stands on disk around version 2 records: the header that keeps older programs out, the lock that is a folder, and the readers
//! that stay with version 1. Synthetic data, test keys.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, dead_code)]
mod common;
#[path = "common/v2.rs"]
mod v2;
use entropa_core::transparency_log::encode_record;
use entropa_core::Probe;
use entropa_ledger::header::{read_header, says_records_2, RECORDS_2_HEADER};
use entropa_ledger::*;
use std::path::Path;

fn key() -> Probe {
    Probe::from_signing_key_hex(&"2c".repeat(32)).unwrap()
}
fn read(d: &Path, f: &str) -> String {
    std::fs::read_to_string(d.join(f)).unwrap()
}

#[test]
fn f1_the_header_of_version_2_has_one_text_and_the_ledger_opens_with_it() {
    let (k, d) = (key(), common::tmpdir("f1"));
    v2::put(&d, &k, &[v2::old_decision(&k, 1)]);
    assert!(!says_records_2(&d).unwrap());
    assert_eq!(RECORDS_2_HEADER, "{\"format\":4,\"records\":2}");
    std::fs::write(d.join("ledger.id"), RECORDS_2_HEADER).unwrap();
    assert!(says_records_2(&d).unwrap());
    assert_eq!(read_header(&d).unwrap(), None);
    assert_eq!(FileStore::open_read_only(&d).unwrap().len(), 1);
    assert_eq!(read_raw_live(&d, &mut |_| {}).unwrap().leaves.len(), 1);
    let (r, c) = (read(&d, "records.log"), read(&d, "checkpoints.log"));
    let bytes = |h: &str| {
        MemoryStore::from_ledger_bytes(r.as_bytes(), c.as_bytes(), b"", Some(h.as_bytes()))
    };
    assert_eq!(bytes(RECORDS_2_HEADER).unwrap().len(), 1);
    for other in [
        "",
        "{}",
        r#"{"format":4}"#,
        r#"{"format":4,"records":1}"#,
        r#"{"format":4,"records":3}"#,
        r#"{"format":5,"records":2}"#,
        r#"{"records":2,"format":4}"#,
        "{\"format\":4,\"records\":2}\n",
    ] {
        std::fs::write(d.join("ledger.id"), other).unwrap();
        assert!(FileStore::open_read_only(&d).is_err(), "{other:?}");
        assert!(read_raw_live(&d, &mut |_| {}).is_err(), "{other:?}");
        assert!(bytes(other).is_err(), "{other:?}");
    }
}

#[test]
fn f2_a_lock_that_is_a_folder_stops_every_writer_of_version_1_and_no_reader() {
    let (k, d) = (key(), common::tmpdir("f2"));
    std::fs::create_dir_all(d.join(".lock")).unwrap();
    let refused = |r: Result<FileStore, LedgerError>| match r {
        Err(LedgerError::Verify(m)) => m == HOLDS_VERSION_2,
        _ => false,
    };
    assert!(refused(FileStore::open(&d)));
    assert!(refused(FileStore::open_to_append(&d)));
    assert!(refused(FileStore::open_to_append_as(&d, &k.pubkey_hex())));
    assert!(!d.join("records.log").exists());
    assert_eq!(FileStore::open_read_only(&d).unwrap().len(), 0);
}

#[test]
fn f3_a_store_knows_whether_it_holds_version_2() {
    let k = key();
    let names = v2::record(&k, &v2::names(&k, "decisions", None, false));
    let old = v2::old_decision(&k, 1);
    for (tag, records, holds) in [
        ("f3-old", vec![old.clone()], false),
        ("f3-new", vec![old.clone(), names.clone()], true),
    ] {
        let d = common::tmpdir(tag);
        v2::put(&d, &k, &records);
        let store = FileStore::open(&d).unwrap();
        assert_eq!(store.holds_version_2().unwrap(), holds, "{tag}");
        std::fs::write(d.join("ledger.id"), RECORDS_2_HEADER).unwrap();
        assert!(store.holds_version_2().unwrap(), "{tag}: by the header");
    }
    assert!(is_version_2(&names) && !is_version_2(&old));
    assert!(!is_version_2(b"no record"));
}

#[test]
fn f4_a_bundle_never_takes_a_version_2_record() {
    let k = key();
    let (g, store, _, _) = common::run_mem(7, 3);
    assert!(g.export_bundle(&store).is_ok(), "control");
    let agent = v2::signed(&k, v2::decision(&k, 1, None, false, "chat"));
    let all = [
        v2::record(&k, &v2::names(&k, "decisions", None, false)),
        v2::record(&k, &v2::word(&k, "label", "x-a", None)),
        v2::record(&k, &v2::decision(&k, 1, None, false, "chat")),
        v2::record(&k, &v2::work(&k, 1, None, false, "builder-agent")),
        encode_record(&agent, Some("agent.invocation")).unwrap(),
    ];
    for (i, r) in all.iter().enumerate() {
        let (g, store, _, _) = common::run_mem(7, 3);
        let mut records: Vec<_> = (0..store.len()).map(|n| store.record(n).unwrap()).collect();
        records.push(r.clone());
        let mut log = entropa_core::transparency_log::TransparencyLog::new();
        for r in &records {
            log.append(r);
        }
        let mut cps = store.checkpoints();
        cps.push(log.checkpoint(&k, cps.last().unwrap().timestamp + 1));
        let cps: Vec<_> = cps
            .iter()
            .map(|c| serde_json::to_string(c).unwrap())
            .collect();
        let d = common::tmpdir(&format!("f4-{i}"));
        std::fs::create_dir_all(&d).unwrap();
        v2::write(&d, &records, &cps);
        let store = FileStore::open_read_only(&d).unwrap();
        assert!(
            matches!(g.export_bundle(&store), Err(LedgerError::Invalid(_))),
            "{i}"
        );
    }
}
