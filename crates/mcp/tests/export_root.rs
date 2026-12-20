//! An exported log is loaded only when its records hash to its checkpoint's root, so `list_records` never shows records
//! that the signed head does not cover. All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_core::transparency_log::{encode_record, TransparencyLog};
use entropa_core::Probe;
use entropa_mcp::FileSource;
use serde_json::json;

fn export(head: &entropa_core::transparency_log::Checkpoint, records: &[Vec<u8>]) -> String {
    json!({"checkpoint": cp_json(head), "records": records.iter().map(hex::encode).collect::<Vec<_>>()})
        .to_string()
}

fn records_of(w: &World, n: usize) -> Vec<Vec<u8>> {
    (0..n).map(|i| w.receipt(i).record).collect()
}

fn refused_for_root(text: &str) {
    let e =
        FileSource::from_json(text).expect_err("an export the root does not cover must be refused");
    assert!(e.contains("root"), "the refusal names the root: {e}");
}

#[test]
fn er1_a_changed_record_under_a_valid_signed_checkpoint_is_refused() {
    let w = world(4);
    assert!(
        w.head.verify_signature(&w.probe.pubkey_hex()),
        "the head itself is valid and signed"
    );
    let mut recs = records_of(&w, 4);
    recs[1] = encode_record("event-planted", Some("test")).unwrap();
    refused_for_root(&export(&w.head, &recs));
}

#[test]
fn er2_records_in_another_order_are_refused() {
    let w = world(4);
    let mut recs = records_of(&w, 4);
    recs.swap(0, 3);
    refused_for_root(&export(&w.head, &recs));
}

#[test]
fn er3_an_empty_export_needs_the_empty_root() {
    let probe = Probe::spawn();
    let mut head = TransparencyLog::new().checkpoint(&probe, 1_700_000_000);
    assert!(
        FileSource::from_json(&export(&head, &[])).is_ok(),
        "the empty log's own checkpoint loads"
    );
    head.root = [7u8; 32];
    refused_for_root(&export(&head, &[]));
}

#[test]
fn er4_an_export_whose_records_match_its_root_still_loads() {
    let w = world(5);
    let src = FileSource::from_json(&export(&w.head, &records_of(&w, 5))).unwrap();
    use entropa_mcp::LogSource;
    assert_eq!(src.head().unwrap(), w.head);
    assert_eq!(src.read(0, 10).unwrap().len(), 5);
}
