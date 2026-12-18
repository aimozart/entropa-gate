//! A ledger record that does not decode as an event is reported as that, not as a signature failure (which reads as
//! tampering); a decodable event signed by another key is still a signature failure. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::transparency_log::{encode_record, TransparencyLog};
use entropa_core::Probe;
use entropa_ledger::{FileStore, LedgerStore};
use entropa_nodecore::{append, decision_fields, verify_ledger, NodeError};
use std::path::{Path, PathBuf};

fn probe(b: u8) -> Probe {
    Probe::from_signing_key_hex(&format!("{b:02x}").repeat(32)).unwrap()
}
fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "nodecore-verify-texts-{tag}-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}
const REQ: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"run-1","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":1,"output_tokens":1,"cost_micro_usd":1,"ts":1800000000}"#;

fn verify_text(d: &Path, pubkey: &str) -> String {
    match verify_ledger(d, "decisions", |_| true, pubkey) {
        Err(NodeError::Verify(m)) => m,
        other => panic!("expected a verification failure, got {other:?}"),
    }
}

#[test]
fn v1_a_record_that_is_not_an_event_is_reported_as_not_decoding() {
    let d = dir("v1");
    let p = probe(7);
    let rec = encode_record(r#"{"not":"an event"}"#, Some("platinum.decision")).unwrap();
    {
        let mut s = FileStore::open(&d.join("decisions")).unwrap();
        s.append(&rec).unwrap();
        let mut log = TransparencyLog::new();
        log.append(&rec);
        s.put_checkpoint(&log.checkpoint(&p, 1_800_000_000))
            .unwrap();
    }
    let m = verify_text(&d, &p.pubkey_hex());
    assert!(
        m.contains("record 0") && m.contains("does not decode"),
        "{m}"
    );
    assert!(!m.contains("signature"), "{m}");
}

#[test]
fn v2_an_event_signed_by_another_key_is_still_a_signature_failure() {
    let d = dir("v2");
    let signer = probe(7);
    let fields = decision_fields(REQ, &signer.pubkey_hex()).unwrap();
    append(&d, "decisions", &signer, &fields).unwrap();
    let m = verify_text(&d, &probe(9).pubkey_hex());
    assert!(
        m.contains("record 0") && m.contains("signature does not verify"),
        "{m}"
    );
}
