// The oracle over one witness pin file, shared by the fuzz target (pin_file.rs) and the replay test (tests/pinned_props.rs): it is
// taken only when it holds 1 to 16 different keys, each under its own hash, and nothing else.
use entropa_ledger::WitnessPins;
use entropa_witness::log_id_for;
use serde_json::Value;
use std::collections::BTreeSet;

/// Check one text; true when it was taken as a pin file.
fn check_pin_file(text: &str) -> bool {
    if WitnessPins::from_json(text).is_err() {
        return false;
    }
    let v: Value = serde_json::from_str(text).expect("JSON");
    let list = v["witnesses"].as_array().expect("a list");
    let keys: BTreeSet<&str> = list
        .iter()
        .map(|e| e["pubkey_hex"].as_str().expect("a key"))
        .collect();
    assert!((1..=16).contains(&list.len()) && keys.len() == list.len());
    let only = |v: &Value, n| v.as_object().is_some_and(|o| o.len() == n);
    assert!(only(&v, 1));
    for e in list {
        assert!(only(e, 2));
        assert_eq!(e["key_id"], log_id_for(e["pubkey_hex"].as_str().expect("a key")));
    }
    true
}
