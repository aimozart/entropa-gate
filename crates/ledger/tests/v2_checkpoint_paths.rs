//! A ledger whose newest checkpoint is v2 (counter and chain link), the shape the node writes, sent to a witness
//! the way the node's witness sync sends it, and exported as a static bundle for the browser verifier. The same
//! records under a v1 checkpoint are the control.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_core::anchor::{sign_v2, AnyCheckpoint};
use entropa_core::pqc::Probe;
use entropa_ledger::*;
use entropa_witness::{log_id_for, LogConfig, State, StateStore, StoreError, Witness};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Mutex;

const SEED: u64 = 21;

#[derive(Default)]
struct Mem(Mutex<BTreeMap<String, (State, u64)>>);

impl StateStore for Mem {
    fn get(&self, log_id: &str) -> Result<Option<(State, String)>, StoreError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(log_id)
            .map(|(s, n)| (*s, n.to_string())))
    }
    fn compare_and_swap(
        &self,
        log_id: &str,
        expected: Option<&str>,
        new: &State,
    ) -> Result<(), StoreError> {
        let mut m = self.0.lock().unwrap();
        let now = m.get(log_id).map(|(_, n)| n.to_string());
        assert_eq!(now.as_deref(), expected, "the probe store saw a race");
        let n = m.get(log_id).map_or(1, |(_, n)| n + 1);
        m.insert(log_id.to_string(), (*new, n));
        Ok(())
    }
    fn record_equivocation(&self, _: &str, _: &str) -> Result<(), StoreError> {
        Ok(())
    }
}

/// The generator's records under its own v1 checkpoints (control), and the same records under one v2 checkpoint
/// signed by the same log key over the same root and size.
fn stores() -> (Generator, MemoryStore, MemoryStore) {
    let mut g = generator(SEED);
    let mut v1 = MemoryStore::default();
    g.run(&mut v1, scenarios(2), START).unwrap();
    let head = v1.checkpoints().last().cloned().unwrap();
    let mut v2 = MemoryStore::default();
    for i in 0..v1.len() {
        v2.append(&v1.record(i).unwrap()).unwrap();
    }
    let keys = Keys::from_seed(SEED).unwrap();
    let log = keys.probe(Handle::LogSigner).unwrap();
    let cp = sign_v2(log, 1, &[0; 32], &head.root, head.size, head.timestamp).unwrap();
    v2.put_checkpoint_v2(&cp).unwrap();
    (g, v1, v2)
}

/// The cosign request body exactly as the node's witness sync builds it from the store's newest checkpoint.
fn sync_body(store: &MemoryStore) -> String {
    let cp = store.checkpoints().last().cloned().unwrap();
    let log_id = log_id_for(&cp.proposer_pubkey);
    match store.any_checkpoints().last() {
        Some(AnyCheckpoint::V2(c)) => {
            json!({"v":2,"log_id":log_id,"checkpoint":c,"consistency":Vec::<String>::new()}).to_string()
        }
        _ => json!({"v":1,"log_id":log_id,"checkpoint":{"root":hex::encode(cp.root),"size":cp.size,"timestamp":cp.timestamp,"proposer_pubkey":cp.proposer_pubkey,"signature":cp.signature},"consistency":Vec::<String>::new()}).to_string(),
    }
}

fn cosign(store: &MemoryStore) -> Result<String, String> {
    let cp = store.checkpoints().last().cloned().unwrap();
    let w = Witness::new(
        vec![LogConfig {
            log_id: log_id_for(&cp.proposer_pubkey),
            pubkey_hex: cp.proposer_pubkey.clone(),
            allow_first: true,
        }],
        Mem::default(),
        Probe::from_signing_key_hex(&"c6".repeat(32)).unwrap(),
    )
    .unwrap();
    w.cosign(&sync_body(store), cp.timestamp + 1)
        .map_err(|e| format!("{e:?}"))
}

#[test]
fn vp0_control_the_v1_ledger_is_cosigned_and_its_bundle_verifies() {
    let (g, v1, _) = stores();
    assert!(cosign(&v1).is_ok(), "{:?}", cosign(&v1));
    let b = g.export_bundle(&v1).unwrap();
    assert!(verify_bundle(&b).is_ok(), "{:?}", verify_bundle(&b));
}

#[test]
fn vp1_a_witness_cosigns_a_ledger_whose_newest_checkpoint_is_v2() {
    let (_, _, v2) = stores();
    assert!(
        cosign(&v2).is_ok(),
        "the witness refused: {:?}",
        cosign(&v2)
    );
}

#[test]
fn vp2_the_bundle_of_a_ledger_whose_newest_checkpoint_is_v2_verifies() {
    let (g, _, v2) = stores();
    let b = g.export_bundle(&v2).map_err(|e| format!("export: {e:?}"));
    let r = b
        .as_deref()
        .map_err(|e| e.clone())
        .and_then(|b| verify_bundle(b).map_err(|e| format!("verify: {e:?}")));
    assert!(r.is_ok(), "{r:?}");
}
