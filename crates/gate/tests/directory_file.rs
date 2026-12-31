//! An approvals directory file is taken only when every part of it is understood: anything else is refused whole, so a
//! revocation written wrongly is never read as an active key.
#![cfg_attr(unix, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
#[cfg(unix)]
mod in_version_3;
use entropa_approvals::{ActionClass, Actor, Directory, Role};
use entropa_gate::work::{set_directory, set_directory_file};
#[cfg(unix)]
use in_version_3::InVersion3;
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

#[cfg(unix)]
fn gate(n: &Node, command: &str, more: &[&str], stdin: &str) -> (i32, String, String) {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut c = Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
        .args(["work", command, "--dir", n.dir.to_str().unwrap()])
        .args(more)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // a command that reads nothing may be gone before the write
    let _ = c.stdin.take().unwrap().write_all(stdin.as_bytes());
    let o = c.wait_with_output().unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    (o.status.code().unwrap(), text(&o.stdout), text(&o.stderr))
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn df7_a_revocation_past_the_end_of_the_log_is_stored_with_a_warning_every_time() {
    use entropa_approvals::{encode, sign, Event};
    let n = node();
    let issuer = entropa_core::Probe::spawn();
    entropa_gate::work::configure(&n.dir, &issuer.pubkey_hex(), "work-node", &[]).unwrap();
    let bob = entropa_core::Probe::spawn();
    let key = bob.pubkey_hex();
    let id = entropa_approvals::key_id(&key);
    let set = |at: Value| {
        let mut a = actor(&key);
        a["revoked_at"] = at;
        std::fs::write(&n.file, json!({ "actors": [a] }).to_string()).unwrap();
        let (code, out, err) = gate(&n, "directory", &["--file", n.file.to_str().unwrap()], "");
        assert_eq!((code, out.trim()), (0, "stored"), "{err}");
        err
    };
    let warned = |err: &str, at: u64, len: u64| {
        err.lines().count() == 1
            && [
                id.clone(),
                format!("revoked_at {at}"),
                format!("holds {len} events"),
                "this key is STILL ACTIVE".into(),
            ]
            .iter()
            .all(|t| err.contains(t.as_str()))
    };
    // an empty log: 0 is in force from the first event on, 1 is not
    assert_eq!(set(Value::Null), "");
    assert_eq!(set(json!(0)), "");
    for _ in 0..2 {
        let err = set(json!(1));
        assert!(warned(&err, 1, 0), "{err:?}");
    }
    // the key the warning names is active, as it says
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let node_id = entropa_approvals::node_id(
        std::fs::read_to_string(n.dir.join("node.pub"))
            .unwrap()
            .trim(),
    );
    let ask = |h: &str| {
        let e = Event::request_v3(
            &node_id,
            &id,
            now,
            ActionClass::Merge,
            &h.repeat(32),
            "w",
            60,
        );
        encode(&sign(&bob, &e).unwrap()).unwrap()
    };
    assert_eq!(gate(&n, "approve", &[], &ask("11")).0, 0);
    // one event: 1 is now in force, 2 is not, and a Unix time never will be
    assert_eq!(set(json!(1)), "");
    let (code, _, err) = gate(&n, "approve", &[], &ask("22"));
    assert_eq!((code, err.trim()), (1, "refused: revoked"));
    let err = set(json!(2));
    assert!(warned(&err, 2, 1), "{err:?}");
    let err = set(json!(1_767_000_000));
    assert!(warned(&err, 1_767_000_000, 1), "{err:?}");
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn df8_the_user_is_told_why_a_directory_is_refused_or_no_longer_loads() {
    let n = node();
    let issuer = entropa_core::Probe::spawn();
    entropa_gate::work::configure(&n.dir, &issuer.pubkey_hex(), "work-node", &[]).unwrap();
    let key = entropa_core::Probe::spawn();
    let good = actor(&key.pubkey_hex());
    let changed = |f: &str, v: Value| {
        let mut a = good.clone();
        a[f] = v;
        json!({ "actors": [a] }).to_string()
    };
    let cases = [
        (changed("key_id", json!("0123456789abcdef")), "key_id"),
        (changed("revokedat", json!(0)), "unknown field"),
        (changed("revoked_at", json!("0")), "revoked_at"),
        (json!({"actors": [good, good]}).to_string(), "listed twice"),
    ];
    let e = entropa_approvals::Event::consume(
        &entropa_approvals::key_id(&key.pubkey_hex()),
        1,
        &"11".repeat(32),
    )
    .v3();
    let event = entropa_approvals::encode(&entropa_approvals::sign(&key, &e).unwrap()).unwrap();
    let mut wrong = Vec::new();
    let (_, _, unset) = gate(&n, "approve", &[], &event);
    if !unset.starts_with("refused: not_configured\n") || !unset.contains("no approvals directory")
    {
        wrong.push(format!("none set: {unset:?}"));
    }
    for (text, why) in cases {
        std::fs::write(&n.file, &text).unwrap();
        let (code, _, err) = gate(&n, "directory", &["--file", n.file.to_str().unwrap()], "");
        if code != 1 || !err.contains(why) {
            wrong.push(format!("set, {why}: {err:?}"));
        }
        // as an earlier version may have stored it
        let stored = n.dir.join("approvals-directory.json");
        std::fs::write(&stored, &text).unwrap();
        std::fs::set_permissions(&stored, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        let (code, _, err) = gate(&n, "approve", &[], &event);
        if code != 1 || !err.starts_with("refused: not_configured\n") || !err.contains(why) {
            wrong.push(format!("stored, {why}: {err:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Set these actors through the command; it must succeed. Returns what it wrote to stderr.
#[cfg(unix)]
fn set(n: &Node, actors: &[Value]) -> String {
    std::fs::write(&n.file, json!({ "actors": actors }).to_string()).unwrap();
    let (code, out, err) = gate(n, "directory", &["--file", n.file.to_str().unwrap()], "");
    assert_eq!((code, out.trim()), (0, "stored"), "{err}");
    err
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn df9_undoing_a_revocation_is_said_for_each_key() {
    use entropa_approvals::{encode, key_id, node_id, sign, Event};
    let n = node();
    let issuer = entropa_core::Probe::spawn();
    entropa_gate::work::configure(&n.dir, &issuer.pubkey_hex(), "work-node", &[]).unwrap();
    let (bob, eve) = (entropa_core::Probe::spawn(), entropa_core::Probe::spawn());
    let id = key_id(&bob.pubkey_hex());
    let at = |v: Value| {
        let mut a = actor(&bob.pubkey_hex());
        a["revoked_at"] = v;
        a
    };
    let other = actor(&eve.pubkey_hex());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let node_pub = std::fs::read_to_string(n.dir.join("node.pub")).unwrap();
    let node_id = node_id(node_pub.trim());
    let ask = |h: &str| {
        let e = Event::request_v3(
            &node_id,
            &id,
            now,
            ActionClass::Merge,
            &h.repeat(32),
            "w",
            60,
        );
        gate(
            &n,
            "approve",
            &[],
            &encode(&sign(&bob, &e).unwrap()).unwrap(),
        )
        .0
    };
    assert_eq!(set(&n, &[at(Value::Null), other.clone()]), "");
    assert_eq!(
        (ask("11"), ask("22")),
        (0, 0),
        "setup: two events in the log"
    );

    let mut wrong = Vec::new();
    for (name, new, said) in [
        (
            "raised past the end",
            vec![at(json!(3)), other.clone()],
            vec!["index 0", "revoked_at 3", "ACTIVE AGAIN"],
        ),
        (
            "raised within the log",
            vec![at(json!(2)), other.clone()],
            vec!["index 0", "revoked_at 2", "count again"],
        ),
        (
            "left out",
            vec![other.clone()],
            vec!["index 0", "gone from the directory"],
        ),
        (
            "an empty directory",
            vec![],
            vec!["index 0", "gone from the directory"],
        ),
        (
            "dropped",
            vec![at(Value::Null), other.clone()],
            vec!["index 0", "ACTIVE AGAIN"],
        ),
    ] {
        // revoking, and setting the same again, says nothing
        assert_eq!(set(&n, &[at(json!(0)), other.clone()]), "", "{name}");
        assert_eq!(set(&n, &[at(json!(0)), other.clone()]), "", "{name}");
        let err = set(&n, &new);
        if err.lines().count() != 1 || !err.contains(&id) || !said.iter().all(|t| err.contains(t)) {
            wrong.push(format!("{name}: {err:?}"));
        }
        if name == "dropped" {
            assert_eq!(ask("33"), 0, "the key is active again, as the warning says");
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn df10_revocations_that_cannot_be_compared_are_said_so() {
    use std::os::unix::fs::PermissionsExt;
    let n = node();
    let good = actor(&entropa_core::Probe::spawn().pubkey_hex());
    assert_eq!(
        set(&n, std::slice::from_ref(&good)),
        "",
        "nothing was stored before"
    );
    let stored = n.dir.join("approvals-directory.json");
    std::fs::write(&stored, with("revokedat", json!(0))).unwrap();
    std::fs::set_permissions(&stored, PermissionsExt::from_mode(0o600)).unwrap();
    let err = set(&n, &[good]);
    assert!(
        err.contains("could not be compared") && err.contains("unknown field"),
        "{err:?}"
    );
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn df11_a_pubkey_that_is_no_key_is_refused() {
    let n = node();
    let mut wrong = Vec::new();
    for key in [
        "zz".to_string(),
        " ".into(),
        "abc".into(),
        "ab".into(),
        "ab".repeat(32),
        "ab".repeat(1951),
        "ab".repeat(1953),
        format!("{} ", "ab".repeat(1952)),
    ] {
        // `actor` computes the id the same way the gate does, so only the key itself is wrong
        if taken(&n, &json!({ "actors": [actor(&key)] }).to_string()) {
            wrong.push(format!(
                "{} characters, id {:?}",
                key.len(),
                entropa_approvals::key_id(&key)
            ));
        }
    }
    assert!(wrong.is_empty(), "taken: {wrong:?}");
}
