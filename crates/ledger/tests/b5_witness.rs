//! A witness cosign request in version 2 carries the checkpoint in its own version (the key set of its checkpoint line: v1,
//! v2 or v3) and the witness checks the signature under that version. Every signed field is bound: a v2 checkpoint signed
//! over the v1 digest, or with its counter or chain link changed, is a bad signature. A v3 checkpoint gets a statement in
//! version 2 that names the ledger, and two v3 ledgers on one key keep separate witness state. Fixed seeds; synthetic data.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::anchor::{sign_v2, sign_v3};
use entropa_core::merkle::{self, Hash};
use entropa_core::pqc::Probe;
use entropa_core::transparency_log::TransparencyLog;
use entropa_witness::{log_id_for, LogConfig, State, StateStore, StoreError, Witness};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const LOG: Hash = [0x3c; 32];
const OTHER: Hash = [0x4d; 32];
const TS: u64 = 1_700_000_000;

fn key() -> Probe {
    Probe::from_signing_key_hex(&hex::encode([6u8; 32])).unwrap()
}
fn rec(tag: &str, i: usize) -> Vec<u8> {
    format!("{tag}-record-{i}").into_bytes()
}
fn root(tag: &str, n: usize) -> Hash {
    merkle::root(
        &(0..n)
            .map(|i| merkle::leaf_hash(&rec(tag, i)))
            .collect::<Vec<_>>(),
    )
    .unwrap()
}

#[derive(Default)]
struct Mem {
    state: Mutex<BTreeMap<String, (State, u64)>>,
    equivocations: AtomicUsize,
}
impl StateStore for Mem {
    fn get(&self, log_id: &str) -> Result<Option<(State, String)>, StoreError> {
        Ok(self
            .state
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
        let mut m = self.state.lock().unwrap();
        assert_eq!(
            m.get(log_id).map(|(_, n)| n.to_string()).as_deref(),
            expected,
            "a race in the test store"
        );
        let n = m.get(log_id).map_or(1, |(_, n)| n + 1);
        m.insert(log_id.to_string(), (*new, n));
        Ok(())
    }
    fn record_equivocation(&self, _: &str, _: &str) -> Result<(), StoreError> {
        self.equivocations.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// A witness that watches `key()` and allows a first checkpoint on trust, with its state store.
fn witness() -> (Witness<Arc<Mem>, Probe>, Arc<Mem>) {
    let pk = key().pubkey_hex();
    let store = Arc::new(Mem::default());
    let w = Witness::new(
        vec![LogConfig {
            log_id: log_id_for(&pk),
            pubkey_hex: pk,
            allow_first: true,
        }],
        Arc::clone(&store),
        Probe::from_signing_key_hex(&"c6".repeat(32)).unwrap(),
    )
    .unwrap();
    (w, store)
}

/// The same witness with `LOG` and `OTHER` listed as the key's v3 ledgers.
fn witness_listing() -> (Witness<Arc<Mem>, Probe>, Arc<Mem>) {
    let (w, store) = witness();
    let ids = [hex::encode(LOG), hex::encode(OTHER)];
    let w = w.with_v3_ledgers(&log_id_for(&key().pubkey_hex()), &ids);
    (w.unwrap(), store)
}

/// A version 2 request for this checkpoint line object, with an empty consistency proof (a first cosign).
fn request(cp: Value) -> String {
    json!({"v":2,"log_id":log_id_for(&key().pubkey_hex()),"checkpoint":cp,"consistency":Vec::<String>::new()}).to_string()
}
fn cosign(w: &Witness<Arc<Mem>, Probe>, body: &str) -> Result<Value, String> {
    w.cosign(body, TS + 10)
        .map(|s| serde_json::from_str(&s).unwrap())
        .map_err(|e| format!("{e:?}"))
}
fn v2_line(tag: &str, n: usize) -> Value {
    serde_json::to_value(sign_v2(&key(), 1, &[0; 32], &root(tag, n), n, TS).unwrap()).unwrap()
}
fn v3_line(log: &Hash, tag: &str, n: usize) -> Value {
    serde_json::to_value(
        sign_v3(&key(), log, "decisions", 1, &[0; 32], &root(tag, n), n, TS).unwrap(),
    )
    .unwrap()
}

#[test]
fn w1_a_v2_request_with_a_v2_checkpoint_is_cosigned_with_a_v1_statement() {
    let (w, _) = witness();
    let st = cosign(&w, &request(v2_line("a", 3))).unwrap();
    assert_eq!(st["v"], 1, "{st}");
    assert_eq!(st["size"], 3, "{st}");
    assert_eq!(st["root"], hex::encode(root("a", 3)), "{st}");
}

#[test]
fn w1b_a_v2_request_with_a_v1_checkpoint_is_cosigned_as_a_v1_request_is() {
    let (w, _) = witness();
    let mut log = TransparencyLog::new();
    for i in 0..3 {
        log.append(&rec("a", i));
    }
    let cp = serde_json::to_value(log.checkpoint(&key(), TS)).unwrap();
    assert!(cosign(&w, &request(cp)).is_ok());
}

#[test]
fn w2_a_v2_checkpoint_carrying_the_v1_signature_of_the_same_fields_is_a_bad_signature() {
    let (w, _) = witness();
    let mut log = TransparencyLog::new();
    for i in 0..3 {
        log.append(&rec("a", i));
    }
    let v1 = log.checkpoint(&key(), TS);
    let mut cp = v2_line("a", 3);
    cp["signature"] = json!(v1.signature);
    assert_eq!(cosign(&w, &request(cp)), Err("BadSignature".into()));
}

#[test]
fn w3_w4_a_v2_checkpoint_with_its_counter_or_chain_link_changed_is_a_bad_signature() {
    for (k, v) in [
        ("counter", json!(2)),
        ("prev", json!(hex::encode([1u8; 32]))),
    ] {
        let (w, _) = witness();
        let mut cp = v2_line("a", 3);
        cp[k] = v;
        assert_eq!(cosign(&w, &request(cp)), Err("BadSignature".into()), "{k}");
    }
}

#[test]
fn w3b_a_v3_checkpoint_with_its_log_id_or_role_changed_is_a_bad_signature() {
    for (k, v) in [
        ("log_id", json!(hex::encode(OTHER))),
        ("role", json!("evidence")),
    ] {
        let (w, _) = witness();
        let mut cp = v3_line(&LOG, "a", 3);
        cp[k] = v;
        assert_eq!(cosign(&w, &request(cp)), Err("BadSignature".into()), "{k}");
    }
}

#[test]
fn w5_a_v2_request_naming_a_key_the_witness_does_not_watch_is_an_unknown_log() {
    let (w, _) = witness();
    let other = Probe::from_signing_key_hex(&hex::encode([7u8; 32])).unwrap();
    let mut body: Value = serde_json::from_str(&request(v2_line("a", 3))).unwrap();
    body["log_id"] = json!(log_id_for(&other.pubkey_hex()));
    assert_eq!(cosign(&w, &body.to_string()), Err("UnknownLog".into()));
}

#[test]
fn w5b_a_checkpoint_object_with_a_key_set_of_no_version_is_refused_before_any_check() {
    for extra in [("counter", None), ("log_id", Some(json!(hex::encode(LOG))))] {
        let (w, _) = witness();
        let mut cp = v2_line("a", 3);
        match &extra {
            (k, None) => {
                cp.as_object_mut().unwrap().remove(*k);
            }
            (k, Some(v)) => cp[*k] = v.clone(),
        }
        let r = cosign(&w, &request(cp));
        // refused on the checkpoint object, not on the request version
        assert!(
            matches!(&r, Err(e) if e.starts_with("Invalid(\"checkpoint")),
            "{extra:?}: {r:?}"
        );
    }
}

#[test]
fn w7_a_v3_checkpoint_gets_a_v2_statement_that_names_its_ledger() {
    let (w, _) = witness_listing();
    let st = cosign(&w, &request(v3_line(&LOG, "a", 3))).unwrap();
    assert_eq!(st["v"], 2, "{st}");
    assert_eq!(st["ledger_id"], hex::encode(LOG), "{st}");
    assert_eq!(st["role"], "decisions", "{st}");
    assert_eq!(st["size"], 3, "{st}");
}

#[test]
fn w8_two_v3_ledgers_on_one_key_are_both_cosigned_and_no_fork_is_recorded() {
    let (w, store) = witness_listing();
    assert!(cosign(&w, &request(v3_line(&LOG, "a", 3))).is_ok());
    let b = cosign(&w, &request(v3_line(&OTHER, "b", 3)));
    assert!(b.is_ok(), "{b:?}");
    assert_eq!(store.equivocations.load(Ordering::SeqCst), 0);
}
