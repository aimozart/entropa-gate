//! Pinned witness keys: only a statement that verifies under a key the verifier was given, for this log, is counted.
//! Fixed seeds; synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_core::pqc::Probe;
use entropa_core::transparency_log::TransparencyLog;
use entropa_ledger::*;
use entropa_witness::{log_id_for, LogConfig, State, StateStore, StoreError, Witness};
use serde_json::{json, Value};

const SEED: u64 = 21;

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

struct Fixture {
    bundle: String,
    log_pin: String,
    records: Vec<Vec<u8>>,
    ts: u64,
    statements: usize,
}

fn fixture() -> Fixture {
    let mut g = generator(SEED);
    let mut s = MemoryStore::default();
    g.run(&mut s, scenarios(2), START).unwrap();
    let bundle = g.export_bundle(&s).unwrap();
    let report = verify_bundle(&bundle).unwrap();
    assert!(report.witnesses >= 1, "the generator witnesses its ledger");
    Fixture {
        log_pin: report.log_fingerprint.clone(),
        records: (0..s.len()).map(|i| s.record(i).unwrap()).collect(),
        ts: s.checkpoints().last().unwrap().timestamp,
        statements: report.witnesses,
        bundle,
    }
}

fn key_of(handle: Handle) -> Probe {
    let k = Keys::from_seed(SEED).unwrap();
    Probe::from_signing_key_hex(&k.probe(handle).unwrap().signing_key_hex()).unwrap()
}
fn other_key(byte: &str) -> Probe {
    Probe::from_signing_key_hex(&byte.repeat(32)).unwrap()
}
fn entry(k: &Probe) -> Value {
    json!({"key_id": log_id_for(&k.pubkey_hex()), "pubkey_hex": k.pubkey_hex()})
}
fn pins(keys: &[&Probe]) -> WitnessPins {
    let list: Vec<Value> = keys.iter().map(|k| entry(k)).collect();
    WitnessPins::from_json(&json!({"witnesses": list}).to_string()).unwrap()
}
fn counts(f: &Fixture, bundle: &str, p: &WitnessPins) -> (usize, usize) {
    let r = verify_bundle_with_witnesses(bundle, &f.log_pin, p).unwrap();
    (r.witnesses_pinned, r.witnesses_unknown)
}

/// A statement by `witness` over the ledger's whole record list, under a checkpoint signed by `log`.
fn statement(f: &Fixture, log: &Probe, witness: Probe, records: usize) -> String {
    let mut t = TransparencyLog::new();
    for r in &f.records[..records] {
        t.append(r);
    }
    let cp = t.checkpoint(log, f.ts);
    let body = json!({"v":1,"log_id":log_id_for(&log.pubkey_hex()),"checkpoint":cp,"consistency":Vec::<String>::new()});
    Witness::new(
        vec![LogConfig {
            log_id: log_id_for(&log.pubkey_hex()),
            pubkey_hex: log.pubkey_hex(),
            allow_first: true,
        }],
        Empty,
        witness,
    )
    .unwrap()
    .cosign(&body.to_string(), f.ts + 1)
    .unwrap()
}
fn with_statement(bundle: &str, statement: String) -> String {
    let mut v: Value = serde_json::from_str(bundle).unwrap();
    v["witnesses"]
        .as_array_mut()
        .unwrap()
        .push(json!(statement));
    v.to_string()
}

#[test]
fn wp1_statements_of_a_pinned_witness_are_counted() {
    let f = fixture();
    let p = pins(&[&key_of(Handle::WitnessAzure)]);
    assert_eq!(counts(&f, &f.bundle, &p), (f.statements, 0));
}

#[test]
fn wp2_statements_of_a_witness_that_is_not_pinned_are_listed_and_not_counted() {
    let f = fixture();
    let p = pins(&[&other_key("c6")]);
    assert_eq!(counts(&f, &f.bundle, &p), (0, f.statements));
}

#[test]
fn wp3_the_same_key_twice_over_one_checkpoint_counts_once() {
    let f = fixture();
    let p = pins(&[&key_of(Handle::WitnessAzure)]);
    let v: Value = serde_json::from_str(&f.bundle).unwrap();
    let again = v["witnesses"][0].as_str().unwrap().to_string();
    let twice = with_statement(&f.bundle, again);
    assert_eq!(counts(&f, &twice, &p).0, f.statements);
}

#[test]
fn wp4_a_pinned_witness_statement_for_another_log_is_not_counted() {
    let f = fixture();
    let p = pins(&[&key_of(Handle::WitnessAzure)]);
    let st = statement(
        &f,
        &other_key("a7"),
        key_of(Handle::WitnessAzure),
        f.records.len(),
    );
    let b = with_statement(&f.bundle, st);
    assert_eq!(counts(&f, &b, &p), (f.statements, 1));
}

#[test]
fn wp5_a_pinned_witness_the_bundle_does_not_name_is_counted() {
    let f = fixture();
    let second = other_key("c6");
    let p = pins(&[&second]);
    let st = statement(
        &f,
        &key_of(Handle::LogSigner),
        other_key("c6"),
        f.records.len(),
    );
    let b = with_statement(&f.bundle, st);
    assert_eq!(counts(&f, &b, &p), (1, f.statements));
}

#[test]
fn wp6_a_statement_with_a_broken_signature_still_refuses_the_bundle() {
    let f = fixture();
    let p = pins(&[&key_of(Handle::WitnessAzure)]);
    let mut v: Value = serde_json::from_str(&f.bundle).unwrap();
    let mut st: Value = serde_json::from_str(v["witnesses"][0].as_str().unwrap()).unwrap();
    st["witness_time"] = json!(st["witness_time"].as_u64().unwrap() + 1);
    v["witnesses"][0] = json!(st.to_string());
    assert!(verify_bundle_with_witnesses(&v.to_string(), &f.log_pin, &p).is_err());
}

#[test]
fn wp7_a_statement_that_names_no_checkpoint_of_the_bundle_still_refuses_it() {
    let f = fixture();
    let p = pins(&[&key_of(Handle::WitnessAzure)]);
    let st = statement(
        &f,
        &key_of(Handle::LogSigner),
        key_of(Handle::WitnessAzure),
        1,
    );
    let b = with_statement(&f.bundle, st);
    assert!(verify_bundle_with_witnesses(&b, &f.log_pin, &p).is_err());
}

#[test]
fn wp8_another_log_pin_is_refused() {
    let f = fixture();
    let p = pins(&[&key_of(Handle::WitnessAzure)]);
    assert!(verify_bundle_with_witnesses(&f.bundle, "0000000000000000", &p).is_err());
}

#[test]
fn wp9_a_pin_file_that_is_not_exact_is_refused() {
    let (a, b) = (other_key("c6"), other_key("d9"));
    assert!(
        WitnessPins::from_json(&json!({"witnesses": [entry(&a), entry(&b)]}).to_string()).is_ok()
    );
    let many: Vec<Value> = (0..=MAX_WITNESS_PINS)
        .map(|i| entry(&other_key(&format!("{:02x}", i + 1))))
        .collect();
    let mut wrong_id = entry(&a);
    wrong_id["key_id"] = json!(log_id_for(&b.pubkey_hex()));
    let mut extra = entry(&a);
    extra["note"] = json!("x");
    let doubled = format!(r#"{{"witnesses":[],"witnesses":[{}]}}"#, entry(&a));
    for (name, text) in [
        ("wrong key_id", json!({"witnesses": [wrong_id]}).to_string()),
        (
            "same key twice",
            json!({"witnesses": [entry(&a), entry(&a)]}).to_string(),
        ),
        ("too many", json!({"witnesses": many}).to_string()),
        (
            "unknown field in an entry",
            json!({"witnesses": [extra]}).to_string(),
        ),
        (
            "unknown top field",
            json!({"witnesses": [entry(&a)], "note": 1}).to_string(),
        ),
        ("duplicated JSON key", doubled),
        ("not JSON", "witnesses".to_string()),
        (
            "not a key",
            json!({"witnesses": [{"key_id": "00", "pubkey_hex": "00"}]}).to_string(),
        ),
    ] {
        assert!(WitnessPins::from_json(&text).is_err(), "{name}");
    }
}
