//! A ledger with version 2 records through the one verifier and the one append path of the node core. Synthetic data, test keys.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "../../ledger/tests/common/v2.rs"]
mod v2;
use entropa_core::transparency_log::encode_record;
use entropa_core::Probe;
use entropa_ledger::header::RECORDS_2_HEADER;
use entropa_ledger::{FileStore, Handle, Kind, LedgerError, HOLDS_VERSION_2};
use entropa_nodecore::{
    append, append_v2, append_v2_to, decision_fields, verify_ledger, NodeError,
};
use std::path::{Path, PathBuf};

const REQUEST: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"r","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;
const A: Option<&str> = Some("acme");

fn key() -> Probe {
    Probe::from_signing_key_hex(&"2d".repeat(32)).unwrap()
}
fn dir(tag: &str) -> PathBuf {
    let of_this_run = &Probe::spawn().pubkey_hex()[..16];
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("version-2-{tag}-{of_this_run}"));
    std::fs::create_dir_all(d.join("l")).unwrap();
    d
}
fn decisions(k: Kind) -> bool {
    k == Kind::PlatinumDecision
}
fn works(k: Kind) -> bool {
    k == Kind::WorkEvent
}
fn files(d: &Path) -> [Vec<u8>; 2] {
    ["records.log", "checkpoints.log"].map(|f| std::fs::read(d.join("l").join(f)).unwrap())
}
/// Two records of version 1, the names, an own word and two decisions.
fn mixed(k: &Probe) -> Vec<Vec<u8>> {
    let r = |v| v2::record(k, &v);
    vec![
        v2::old_decision(k, 1),
        v2::old_decision(k, 2),
        r(v2::names(k, "decisions", A, false)),
        r(v2::word(k, "label", "x-a", Some("An own word"))),
        r(v2::decision(k, 1, A, false, "x-a")),
        r(v2::decision(k, 2, A, false, "chat")),
    ]
}

#[test]
fn v1_a_sound_ledger_of_both_versions_verifies_as_what_it_is_and_nothing_else() {
    let k = key();
    let r = |v| v2::record(&k, &v);
    let work = vec![
        v2::old_work(&k, 1, Handle::BuilderAgent),
        r(v2::names(&k, "work", None, true)),
        r(v2::word(&k, "actor", "x-bot", None)),
        r(v2::work(&k, 2, None, true, "x-bot")),
    ];
    for (tag, records, own, other) in [
        (
            "v1-d",
            mixed(&k),
            decisions as fn(Kind) -> bool,
            works as fn(Kind) -> bool,
        ),
        ("v1-w", work, works, decisions),
    ] {
        let d = dir(tag);
        v2::put(&d.join("l"), &k, &records);
        let line = verify_ledger(&d, "l", own, &k.pubkey_hex()).unwrap();
        assert_eq!(line, format!("OK records={} checkpoints=1", records.len()));
        assert!(verify_ledger(&d, "l", other, &k.pubkey_hex()).is_err());
        assert!(verify_ledger(&d, "l", Kind::is_evidence, &k.pubkey_hex()).is_err());
    }
}

#[test]
fn v2_every_broken_rule_is_named_with_its_record() {
    let (k, stranger) = (key(), Probe::spawn());
    let r = |v| v2::record(&k, &v);
    let good = mixed(&k);
    let with = |at: usize, rec: Vec<u8>| {
        let mut all = good.clone();
        all[at] = rec;
        all
    };
    let payload = v2::signed(&k, v2::decision(&k, 3, A, false, "chat"));
    let mut foreign = v2::decision(&k, 3, A, false, "chat");
    foreign["key_id"] = serde_json::json!(entropa_approvals::key_id(&k.pubkey_hex()));
    let cases: Vec<(&str, Vec<Vec<u8>>)> = vec![
        (
            "record 5: a version 1 record after a version 2 record",
            with(5, v2::old_decision(&k, 3)),
        ),
        (
            "record 2: a version 2 record before the owner's names",
            with(2, r(v2::word(&k, "label", "x-a", None))),
        ),
        (
            "record 5: its names are not those in force",
            with(5, r(v2::decision(&k, 2, A, true, "chat"))),
        ),
        (
            "record 4: an owner's word that no record before it defines",
            with(3, r(v2::word(&k, "reason", "x-a", None))),
        ),
        (
            "record 3: an owner's word for a list this ledger does not have",
            with(3, r(v2::word(&k, "actor", "x-a", None))),
        ),
        (
            "record 2: its owner's names are for another ledger",
            with(2, r(v2::names(&k, "work", A, false))),
        ),
        (
            "record 5: not a record of this ledger",
            with(5, r(v2::work(&k, 1, A, false, "builder-agent"))),
        ),
        (
            "record 5: not an accepted kind for this ledger",
            with(5, encode_record(&payload, Some("work.event")).unwrap()),
        ),
        (
            "record 5: not an accepted kind for this ledger",
            with(5, encode_record(&payload, None).unwrap()),
        ),
        (
            "record 5: signature does not verify",
            with(5, v2::record(&stranger, &foreign)),
        ),
        (
            "record 5: the event does not decode",
            with(5, r(v2::decision(&k, 2, A, false, "loan"))),
        ),
    ];
    for (i, (want, records)) in cases.into_iter().enumerate() {
        let d = dir(&format!("v2-{i}"));
        v2::put(&d.join("l"), &k, &records);
        let e = verify_ledger(&d, "l", decisions, &k.pubkey_hex()).unwrap_err();
        assert!(
            matches!(&e, NodeError::Verify(m) if m == want),
            "{want}: {e:?}"
        );
    }
}

#[test]
fn v3_nothing_appends_version_1_after_version_2() {
    let k = key();
    let fields = decision_fields(REQUEST, &k.pubkey_hex()).unwrap();
    let refused = |e: NodeError| matches!(&e, NodeError::Verify(m) if m == HOLDS_VERSION_2);
    let all_ways = |d: &Path, what: &str| {
        let before = files(d);
        for turn in 0..2 {
            assert!(
                refused(append(d, "l", &k, &fields).unwrap_err()),
                "{what} {turn}"
            );
            assert!(
                refused(append_v2(d, "l", &k, &fields).unwrap_err()),
                "{what} {turn}"
            );
            // a header of version 2 closes the opening itself, only a record of version 2 the append
            match FileStore::open_to_append(&d.join("l")) {
                Ok(mut s) => {
                    let e = append_v2_to(&mut s, &k, &fields).unwrap_err();
                    assert!(refused(e), "{what} {turn}: an open store");
                }
                Err(e) => assert_eq!(
                    e,
                    LedgerError::Verify(HOLDS_VERSION_2.into()),
                    "{what} {turn}: the opening"
                ),
            }
        }
        assert_eq!(files(d), before, "{what}");
    };
    // found on disk
    let d = dir("v3-disk");
    v2::put(&d.join("l"), &k, &mixed(&k));
    all_ways(&d, "on disk");
    // written a moment ago, beside the writer this process keeps open
    let d = dir("v3-warm");
    append_v2(&d, "l", &k, &fields).unwrap();
    let names = v2::record(&k, &v2::names(&k, "decisions", A, false));
    let next = v2::record(&k, &v2::decision(&k, 1, A, false, "chat"));
    v2::add(&d.join("l"), &k, &names);
    assert!(
        refused(append_v2(&d, "l", &k, &fields).unwrap_err()),
        "warm"
    );
    v2::add(&d.join("l"), &k, &next);
    all_ways(&d, "after its own append");
    let line = verify_ledger(&d, "l", decisions, &k.pubkey_hex()).unwrap();
    assert_eq!(line, "OK records=3 checkpoints=3");
    // only the header: a switch that stopped before its first record
    let d = dir("v3-header");
    append_v2(&d, "l", &k, &fields).unwrap();
    std::fs::write(d.join("l/ledger.id"), RECORDS_2_HEADER).unwrap();
    all_ways(&d, "by the header");
    assert!(verify_ledger(&d, "l", decisions, &k.pubkey_hex()).is_ok());
}

#[test]
fn v4_a_lock_that_is_a_folder_says_why_and_the_ledger_still_verifies() {
    let k = key();
    let fields = decision_fields(REQUEST, &k.pubkey_hex()).unwrap();
    let d = dir("v4");
    v2::put(&d.join("l"), &k, &mixed(&k));
    let lock = d.join("l/.lock");
    std::fs::rename(&lock, d.join("old-lock")).unwrap();
    std::fs::create_dir(&lock).unwrap();
    let e = append_v2(&d, "l", &k, &fields).unwrap_err();
    assert!(e.to_string().contains(HOLDS_VERSION_2), "{e}");
    assert!(verify_ledger(&d, "l", decisions, &k.pubkey_hex()).is_ok());
}
