//! The export of a decision ledger with version 2 records says how many records the key holder marks as made-up data; that of a
//! version 1 ledger stays as it was. Nothing here writes version 1 records after version 2. Synthetic data, test keys.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "../../ledger/tests/common/v2.rs"]
mod v2;
use entropa_core::Probe;
use entropa_platinum::{export_decisions_with, export_evidence_with, init, log_with, verify_with};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn node(tag: &str) -> (PathBuf, Probe) {
    let of_this_run = &Probe::spawn().pubkey_hex()[..16];
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("version-2-{tag}-{of_this_run}"));
    init(&d).unwrap();
    (d, Probe::from_signing_key_hex(&"3c".repeat(32)).unwrap())
}
fn keys(v: &Value) -> String {
    let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.join(" ")
}

#[test]
fn p1_an_export_counts_what_the_key_holder_marks_and_shows_what_was_in_force() {
    let (d, k) = node("p1");
    let a = Some("acme");
    let r = |v| v2::record(&k, &v);
    let mut names = v2::names(&k, "decisions", a, true);
    names["tenant_text"] = json!("A made-up bank");
    let all = [
        v2::old_decision(&k, 1),
        v2::old_decision(&k, 2),
        v2::old_decision(&k, 3),
        r(names),
        r(v2::word(&k, "label", "x-a", None)),
        r(v2::decision(&k, 1, a, true, "x-a")),
        r(v2::decision(&k, 2, a, true, "chat")),
        r(v2::names(&k, "decisions", None, false)),
        r(v2::decision(&k, 3, None, false, "chat")),
    ];
    v2::put(&d.join("ledger"), &k, &all);
    let pk = k.pubkey_hex();
    assert_eq!(verify_with(&d, &pk).unwrap(), "OK records=9 checkpoints=1");
    let e = export_decisions_with(&d, &pk).unwrap();
    assert_eq!(e["v"], 2);
    assert_eq!(
        e["synthetic"],
        json!({"marked_synthetic": 2, "not_marked": 1, "version_1": 3})
    );
    let r = &e["records"];
    assert_eq!(r.as_array().unwrap().len(), 9);
    assert_eq!(
        (&r[0]["label"], &r[0]["v"]),
        (&json!("nl_query"), &Value::Null)
    );
    assert_eq!(
        (&r[3]["kind"], &r[3]["label"]),
        (&json!("owner.names"), &Value::Null)
    );
    let five = &r[5];
    let got = [
        "tenant",
        "handle",
        "marked_synthetic",
        "label",
        "decision",
        "reason",
        "provider",
        "input_tokens",
    ]
    .map(|f| five[f].clone());
    let want = [
        json!("acme"),
        Value::Null,
        json!(true),
        json!("x-a"),
        json!("allow"),
        json!("user_request"),
        json!("openai"),
        json!(1),
    ];
    assert_eq!(got, want);
    let own = json!([{"word": "acme", "text": "A made-up bank", "changed_later": true}, {"word": "x-a", "text": null, "changed_later": false}]);
    assert_eq!(five["own_words_not_checked"], own);
    assert!(!five["plain"].as_str().unwrap().contains("made-up"));
    assert_eq!(
        (&r[8]["tenant"], &r[8]["marked_synthetic"]),
        (&Value::Null, &json!(false))
    );
    // what a later record gives another value, each by itself
    let changed = json!({"tenant": true, "handle": false, "marked_synthetic": true});
    assert_eq!(five["names_changed_later"], changed);
    let last = json!({"tenant": false, "handle": false, "marked_synthetic": false});
    assert_eq!(r[8]["names_changed_later"], last);
    // the signed text of every record is there whole
    for (i, rec) in all.iter().enumerate() {
        assert_eq!(r[i]["record_hex"], hex::encode(rec));
    }
}

#[test]
fn p4_a_record_that_names_another_key_than_its_own_is_not_exported() {
    let (d, k) = node("p4");
    let mut names = v2::names(&k, "decisions", None, false);
    v2::put(&d.join("ledger"), &k, &[v2::record(&k, &names)]);
    assert!(
        export_decisions_with(&d, &k.pubkey_hex()).is_ok(),
        "control"
    );
    let (d, _) = node("p4-foreign");
    names["key_id"] = json!("0123456789abcdef");
    v2::put(&d.join("ledger"), &k, &[v2::record(&k, &names)]);
    let e = format!("{:?}", export_decisions_with(&d, &k.pubkey_hex()).err());
    assert!(e.contains("key id is not that of the key"), "{e}");
}

#[test]
fn p2_the_export_of_a_version_1_ledger_stays_as_it_was() {
    let (d, k) = node("p2");
    v2::put(&d.join("ledger"), &k, &[v2::old_decision(&k, 1)]);
    let e = export_decisions_with(&d, &k.pubkey_hex()).unwrap();
    assert_eq!((&e["v"], &e["synthetic"]), (&json!(1), &json!(true)));
    assert_eq!(keys(&e), "v generated_at algorithm synthetic pubkey verified records checkpoints witnesses witnesses_older witnesses_skipped witnesses_last_line_cut witnesses_not_for_this_ledger");
    assert_eq!(keys(&e["records"][0]), "index ts plain kind label record_hex payload decision reason subject_hash leaf_hash key_id handle tenant sig_prefix sig_len provider model_id input_tokens output_tokens cost_micro_usd");
}

#[test]
fn p3_no_request_is_logged_after_version_2_and_no_other_ledger_takes_it() {
    let (d, k) = node("p3");
    let r = |v| v2::record(&k, &v);
    let records = [
        r(v2::names(&k, "decisions", None, false)),
        r(v2::decision(&k, 1, None, false, "chat")),
    ];
    for sub in ["ledger", "evidence-ledger"] {
        v2::put(&d.join(sub), &k, &records);
    }
    let request = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"r","provider":"vertex","model_id":"m-1","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;
    let before = std::fs::read(d.join("ledger/records.log")).unwrap();
    let e = log_with(&d, &k, request).unwrap_err();
    assert!(
        e.contains("its header (ledger.id)") && e.contains("nothing was written"),
        "{e}"
    );
    assert_eq!(std::fs::read(d.join("ledger/records.log")).unwrap(), before);
    assert!(verify_with(&d, &k.pubkey_hex()).is_ok());
    let e = export_evidence_with(&d, &k.pubkey_hex()).unwrap_err();
    assert!(
        e.contains("record 0: a version 2 record in a ledger that holds none"),
        "{e}"
    );
}
