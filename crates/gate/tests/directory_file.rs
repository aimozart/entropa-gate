//! An approvals directory file is taken only when every part of it is understood: anything else is refused whole, so a
//! revocation written wrongly is never read as an active key.
#![cfg_attr(unix, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
#[cfg(unix)]
use entropa_approvals::{ActionClass, Actor, Directory, Role};
#[cfg(unix)]
use entropa_gate::work::{set_directory, set_directory_file};
#[cfg(unix)]
use serde_json::{json, Value};
#[cfg(unix)]
use std::path::PathBuf;

#[cfg(unix)]
struct Node {
    _t: tempfile::TempDir,
    dir: PathBuf,
    file: PathBuf,
}

#[cfg(unix)]
fn node() -> Node {
    let t = tempfile::tempdir().unwrap();
    let (dir, file) = (t.path().join("node"), t.path().join("directory.json"));
    entropa_gate::keys::init(&dir).unwrap();
    Node { _t: t, dir, file }
}

#[cfg(unix)]
fn stored(n: &Node) -> Option<Value> {
    let text = std::fs::read(n.dir.join("approvals-directory.json")).ok()?;
    Some(serde_json::from_slice(&text).unwrap())
}

/// Whether the file with this text is taken; a refused one must have stored nothing new.
#[cfg(unix)]
fn taken(n: &Node, text: &str) -> bool {
    let before = stored(n);
    std::fs::write(&n.file, text).unwrap();
    let taken = set_directory_file(&n.dir, &n.file).is_ok();
    assert!(
        taken || stored(n) == before,
        "refused, but something was stored"
    );
    taken
}

#[cfg(unix)]
fn actor(pubkey: &str) -> Value {
    json!({"key_id": entropa_approvals::key_id(pubkey), "pubkey": pubkey, "role": "ai",
        "may_approve": ["merge"], "may_attest_for": [], "revoked_at": null})
}

#[cfg(unix)]
fn with(field: &str, value: Value) -> String {
    let mut a = actor(&"ab".repeat(1952));
    a[field] = value;
    json!({ "actors": [a] }).to_string()
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn df1_a_revocation_that_is_not_a_plain_whole_number_is_refused() {
    let n = node();
    let mut wrong = Vec::new();
    for v in [
        json!("0"),
        json!(-1),
        json!(0.0),
        json!(true),
        json!(false),
        json!(1e30),
        json!(""),
        json!([0]),
        json!({ "at": 0 }),
    ] {
        if taken(&n, &with("revoked_at", v.clone())) {
            wrong.push(v);
        }
    }
    assert!(wrong.is_empty(), "taken as an active key: {wrong:?}");
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn df2_a_field_that_is_not_known_is_refused() {
    let n = node();
    let mut wrong = Vec::new();
    for f in ["revokedat", "revoked", "Revoked_at", "revoked_at "] {
        if taken(&n, &with(f, json!(0))) {
            wrong.push(f.to_string());
        }
    }
    let top = json!({"actors": [actor(&"ab".repeat(1952))], "revoked": ["ab"]});
    if taken(&n, &top.to_string()) {
        wrong.push("at the top".into());
    }
    assert!(wrong.is_empty(), "taken: {wrong:?}");
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn df3_the_same_key_twice_is_refused_whichever_entry_is_last() {
    let n = node();
    let key = "ab".repeat(1952);
    let active = actor(&key);
    let mut revoked = active.clone();
    revoked["revoked_at"] = json!(0);
    let mut other_id = active.clone();
    other_id["key_id"] = json!("0123456789abcdef");
    let mut other_case = active.clone();
    other_case["pubkey"] = json!(key.to_uppercase());
    let mut wrong = Vec::new();
    for (name, pair) in [
        ("revoked, then active", [&revoked, &active]),
        ("active, then revoked", [&active, &revoked]),
        ("twice the same", [&active, &active]),
        ("a second key id", [&revoked, &other_id]),
        ("the key in capitals", [&revoked, &other_case]),
    ] {
        if taken(&n, &json!({ "actors": pair }).to_string()) {
            wrong.push(name);
        }
    }
    assert!(wrong.is_empty(), "taken: {wrong:?}");
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn df4_a_repeated_field_is_refused() {
    let n = node();
    let good = with("revoked_at", json!(0));
    let twice = good.replace(r#""revoked_at":0"#, r#""revoked_at":0,"revoked_at":null"#);
    assert_ne!(good, twice, "setup: nothing was repeated");
    let whole = good.replacen('{', r#"{"actors":[],"#, 1);
    let mut wrong = Vec::new();
    for (name, text) in [("revoked_at", twice), ("actors", whole)] {
        if taken(&n, &text) {
            wrong.push(name);
        }
    }
    assert!(wrong.is_empty(), "taken: {wrong:?}");
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn df5_a_key_id_that_is_not_the_keys_is_refused() {
    let n = node();
    assert!(!taken(&n, &with("key_id", json!("0123456789abcdef"))));
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn df6_every_file_the_gate_writes_is_taken_back_unchanged_and_an_absent_revocation_is_none() {
    let n = node();
    let mut d = Directory::new();
    let id = d.add(Actor {
        pubkey_hex: entropa_core::Probe::spawn().pubkey_hex(),
        role: Role::Human,
        may_approve: vec![ActionClass::Merge, ActionClass::Publish],
        may_attest_for: vec![],
        revoked_at: None,
    });
    let one = d.add_keyless_human("one");
    d.add_keyless_human("two");
    let service = d.add(Actor {
        pubkey_hex: entropa_core::Probe::spawn().pubkey_hex(),
        role: Role::Service,
        may_approve: vec![],
        may_attest_for: vec![one],
        revoked_at: None,
    });
    d.revoke(&service, 3);
    set_directory(&n.dir, &d).unwrap();
    let written = stored(&n).unwrap();
    assert!(taken(&n, &written.to_string()));
    assert_eq!(stored(&n).unwrap(), written);
    let at = |id: &str| {
        let actors = written["actors"].as_array().unwrap();
        actors.iter().find(|a| a["key_id"] == id).unwrap()["revoked_at"].clone()
    };
    assert_eq!((at(&id), at(&service)), (Value::Null, json!(3)));

    let mut absent = actor(&"ab".repeat(1952));
    absent.as_object_mut().unwrap().remove("revoked_at");
    assert!(taken(&n, &json!({ "actors": [absent] }).to_string()));
    assert_eq!(stored(&n).unwrap()["actors"][0]["revoked_at"], Value::Null);
}
