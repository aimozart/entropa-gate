//! A v2 ledger also shows its checkpoint in a version 1 shape (the same fields, the version 2 signature). A version 1 request
//! built from that view must be refused: the signature does not verify as version 1. All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::anchor::sign_v2;
use entropa_core::pqc::Probe;
use entropa_ledger::*;
use entropa_witness::{
    log_id_for, LogConfig, State, StateStore, StoreError, Witness, WitnessError,
};
use serde_json::json;

struct Empty;

impl StateStore for Empty {
    fn get(&self, _: &str) -> Result<Option<(State, String)>, StoreError> {
        Ok(None)
    }
    fn compare_and_swap(&self, _: &str, _: Option<&str>, _: &State) -> Result<(), StoreError> {
        Ok(())
    }
    fn record_equivocation(&self, _: &str, _: &str) -> Result<(), StoreError> {
        Ok(())
    }
}

#[test]
fn vr1_a_v1_request_made_from_the_v1_view_of_a_v2_ledger_is_refused() {
    let log = Probe::from_signing_key_hex(&"a7".repeat(32)).unwrap();
    let mut s = MemoryStore::default();
    s.append(b"synthetic record").unwrap();
    let mut tree = entropa_core::transparency_log::TransparencyLog::new();
    tree.append(b"synthetic record");
    let root = tree.checkpoint(&log, 1_700_000_000).root;
    let signed = sign_v2(&log, 1, &[0; 32], &root, 1, 1_700_000_000).unwrap();
    s.put_checkpoint_v2(&signed).unwrap();
    let view = s.checkpoints().last().cloned().unwrap();
    let body = json!({"v":1,"log_id":log_id_for(&view.proposer_pubkey),"checkpoint":{"root":hex::encode(view.root),"size":view.size,"timestamp":view.timestamp,"proposer_pubkey":view.proposer_pubkey,"signature":view.signature},"consistency":Vec::<String>::new()});
    let w = Witness::new(
        vec![LogConfig {
            log_id: log_id_for(&view.proposer_pubkey),
            pubkey_hex: view.proposer_pubkey.clone(),
            allow_first: true,
        }],
        Empty,
        Probe::from_signing_key_hex(&"c6".repeat(32)).unwrap(),
    )
    .unwrap();
    assert_eq!(
        w.cosign(&body.to_string(), view.timestamp + 1),
        Err(WitnessError::BadSignature)
    );
}
