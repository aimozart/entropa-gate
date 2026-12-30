//! Who may append what: a version 2 record goes in only through the call that asks its ledger's rules, and nothing of version 1
//! goes in after it. Synthetic data, test keys.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, dead_code)]
mod common;
#[path = "common/v2.rs"]
mod v2;
use entropa_core::transparency_log::encode_record;
use entropa_core::Probe;
use entropa_ledger::*;
use serde_json::Value;
use std::path::Path;

const BY_NAME: &str = "only through the call that asks";

fn key() -> Probe {
    Probe::from_signing_key_hex(&"2d".repeat(32)).unwrap()
}
fn decisions(k: Kind) -> bool {
    k == Kind::PlatinumDecision
}
fn names(k: &Probe) -> Vec<u8> {
    v2::record(k, &v2::names(k, "decisions", Some("acme"), false))
}
fn a_decision(k: &Probe, n: u64) -> Value {
    v2::decision(k, n, Some("acme"), false, "chat")
}
fn records(d: &Path) -> Vec<u8> {
    std::fs::read(d.join("records.log")).unwrap_or_default()
}
/// A ledger with one version 1 decision.
fn old_ledger(name: &str, k: &Probe) -> std::path::PathBuf {
    let d = common::tmpdir(name);
    v2::put(&d, k, &[v2::old_decision(k, 1)]);
    d
}
/// The same ledger, switched, with its names; open, and its rules counted.
fn new_ledger(name: &str, k: &Probe) -> (std::path::PathBuf, FileStore) {
    let d = old_ledger(name, k);
    let mut s = FileStore::open_to_switch(&d, &k.pubkey_hex()).unwrap();
    s.switch_to_version_2().unwrap();
    drop(s);
    v2::write(&d, &[names(k)], &[]);
    v2::cover(&d, k);
    let mut s = FileStore::open_to_append_2(&d, &k.pubkey_hex()).unwrap();
    s.count_owner_rules(decisions).unwrap();
    (d, s)
}

#[test]
fn ra1_no_append_of_version_1_takes_a_version_2_record() {
    let k = key();
    let all = [
        names(&k),
        v2::record(&k, &v2::word(&k, "label", "x-a", None)),
        v2::record(&k, &a_decision(&k, 1)),
        v2::record(&k, &v2::work(&k, 1, None, false, "builder-agent")),
        encode_record(&v2::signed(&k, a_decision(&k, 1)), Some("agent.invocation")).unwrap(),
    ];
    let d = old_ledger("ra1", &k);
    let was = records(&d);
    for (i, r) in all.iter().enumerate() {
        let by_name = |e: Result<usize, LedgerError>| matches!(&e, Err(LedgerError::Invalid(m)) if m.contains(BY_NAME));
        let mut s = FileStore::open(&d).unwrap();
        assert!(by_name(s.append(r)), "{i}: a file store");
        let mut w = s.into_warm().unwrap();
        assert!(by_name(w.append(r)), "{i}: a warm writer");
        assert_eq!(w.len(), 1);
        let mut m = MemoryStore::default();
        assert!(by_name(m.append(r)), "{i}: a store in memory");
        assert_eq!((m.len(), records(&d) == was), (0, true), "{i}");
    }
    // a refusal is no failed write: the same writers go on
    let mut s = FileStore::open(&d).unwrap();
    assert!(s.append(&all[0]).is_err());
    assert_eq!(s.append(&v2::old_decision(&k, 2)), Ok(1));
}

#[test]
fn ra2_the_call_for_version_2_asks_everything_before_it_writes() {
    let k = key();
    let (d, mut s) = new_ledger("ra2", &k);
    let was = records(&d);
    let own = |v: Value| v2::record(&k, &v);
    let other = Probe::from_signing_key_hex(&"2e".repeat(32)).unwrap();
    let mut two_letters = own(a_decision(&k, 1));
    let at = two_letters.len() / 2;
    two_letters[at] ^= 1;
    let refused = [
        (
            "a word nobody defined",
            own(v2::decision(&k, 1, Some("acme"), false, "x-a")),
        ),
        (
            "a tenant that is not in the names",
            own(v2::decision(&k, 1, Some("other"), false, "chat")),
        ),
        (
            "a record of another ledger",
            own(v2::work(&k, 1, Some("acme"), false, "builder-agent")),
        ),
        ("another key", v2::record(&other, &a_decision(&other, 1))),
        (
            "another label",
            encode_record(&v2::signed(&k, a_decision(&k, 1)), Some("owner.names")).unwrap(),
        ),
        (
            "no label",
            encode_record(&v2::signed(&k, a_decision(&k, 1)), None).unwrap(),
        ),
        ("a changed byte", two_letters),
        ("version 1", v2::old_decision(&k, 2)),
        ("no record", b"synthetic".to_vec()),
        ("nothing", vec![]),
    ];
    for (what, r) in &refused {
        assert!(s.append_version_2(r, &k.pubkey_hex()).is_err(), "{what}");
        assert_eq!((s.len(), records(&d) == was), (2, true), "{what}");
    }
    // each of them left the rules where they were
    assert_eq!(
        s.append_version_2(&own(a_decision(&k, 1)), &k.pubkey_hex()),
        Ok(2)
    );
    assert_eq!(
        s.append_version_2(&own(v2::word(&k, "label", "x-a", None)), &k.pubkey_hex()),
        Ok(3)
    );
    let with = own(v2::decision(&k, 2, Some("acme"), false, "x-a"));
    assert_eq!(s.append_version_2(&with, &k.pubkey_hex()), Ok(4));
    drop(s);
    v2::cover(&d, &k);
    let s = FileStore::open_read_only(&d).unwrap();
    assert_eq!(s.owner_rules(decisions).unwrap().seen(), 5);
}

#[test]
fn ra3_the_call_for_version_2_needs_the_switch_and_rules_counted_over_exactly_these_records() {
    let k = key();
    let pubkey = k.pubkey_hex();
    let says = |r: Result<usize, LedgerError>, what: &str| match r {
        Err(LedgerError::Invalid(m) | LedgerError::Verify(m)) => assert!(m.contains(what), "{m}"),
        r => panic!("{what}: {r:?}"),
    };
    // a ledger that still takes version 1 records
    let d = old_ledger("ra3", &k);
    let mut s = FileStore::open_to_switch(&d, &pubkey).unwrap();
    s.count_owner_rules(decisions).unwrap();
    says(
        s.append_version_2(&names(&k), &pubkey),
        "is not closed to version 1",
    );
    s.switch_to_version_2().unwrap();
    // no rule speaks of a version 1 record before the names, but the switch does
    let old = v2::old_decision(&k, 2);
    says(s.append_version_2(&old, &pubkey), "it is of version 1");
    assert_eq!(s.append_version_2(&names(&k), &pubkey), Ok(1));
    // rules that were never counted
    let (d, s) = new_ledger("ra3b", &k);
    drop(s);
    let mut s = FileStore::open_to_append_2(&d, &pubkey).unwrap();
    let next = v2::record(&k, &a_decision(&k, 1));
    says(s.append_version_2(&next, &pubkey), "were not counted");
    // a record a stopped writer left is not in the count
    s.count_owner_rules(decisions).unwrap();
    assert_eq!(s.append_version_2(&next, &pubkey), Ok(2));
    s.count_owner_rules(decisions).unwrap();
    says(s.append_version_2(&next, &pubkey), "were not counted");
    s.set_aside_records_after(2).unwrap();
    assert_eq!(s.append_version_2(&next, &pubkey), Ok(2));
    // the count held a record that is set aside: it is no count of these records any more
    s.set_aside_records_after(2).unwrap();
    says(s.append_version_2(&next, &pubkey), "were not counted");
    drop(s);
    let mut s = FileStore::open_read_only(&d).unwrap();
    s.count_owner_rules(decisions).unwrap();
    assert!(s.append_version_2(&next, &pubkey).is_err(), "read-only");
    assert_eq!(FileStore::open_read_only(&d).unwrap().len(), 2);
}

#[test]
fn ra4_no_version_1_record_goes_in_after_a_version_2_record_or_after_the_switch() {
    let k = key();
    let old = v2::old_decision(&k, 2);
    let closed =
        |r: Result<usize, LedgerError>| r == Err(LedgerError::Verify(HOLDS_VERSION_2.into()));
    let (d, mut s) = new_ledger("ra4", &k);
    let was = records(&d);
    assert!(closed(s.append(&old)), "after the names");
    let warm = s.into_warm().map(|_| 0);
    assert!(closed(warm), "handed to a writer of version 1");
    // switched, and stopped before its names
    let e = old_ledger("ra4b", &k);
    let mut s = FileStore::open_to_switch(&e, &k.pubkey_hex()).unwrap();
    s.switch_to_version_2().unwrap();
    assert!(closed(s.append(&old)), "in the store that switched");
    drop(s);
    let mut s = FileStore::open_to_append_2(&e, &k.pubkey_hex()).unwrap();
    assert!(closed(s.append(&old)), "opened again");
    // neither header nor lock is left, only the records say it
    let f = common::tmpdir("ra4c");
    v2::put(&f, &k, &[v2::old_decision(&k, 1), names(&k)]);
    let mut s = FileStore::open(&f).unwrap();
    assert!(closed(s.append(&old)), "by its last record");
    assert!(records(&d) == was && FileStore::open_read_only(&f).unwrap().len() == 2);
}

#[test]
fn ra5_only_the_key_the_store_was_opened_for_signs_what_goes_in() {
    let k = key();
    let other = Probe::from_signing_key_hex(&"2e".repeat(32)).unwrap();
    let (d, mut s) = new_ledger("ra5", &k);
    let was = records(&d);
    let foreign = v2::record(&other, &a_decision(&other, 1));
    let e = s
        .append_version_2(&foreign, &other.pubkey_hex())
        .unwrap_err();
    assert!(format!("{e:?}").contains("opened for another key"), "{e:?}");
    // the right record, and a caller who names another key
    let own = v2::record(&k, &a_decision(&k, 1));
    assert!(s.append_version_2(&own, &other.pubkey_hex()).is_err());
    assert_eq!((s.len(), records(&d) == was), (2, true));
    assert_eq!(s.append_version_2(&own, &k.pubkey_hex()), Ok(2));
    // the same key in capitals is the same key
    let capitals = k.pubkey_hex().to_uppercase();
    let next = v2::record(&k, &a_decision(&k, 2));
    assert_eq!(s.append_version_2(&next, &capitals), Ok(3));
    // opened for nobody: closed by this very store, its rules counted, and still nobody's record goes in
    let d = old_ledger("ra5b", &k);
    let was = records(&d);
    let mut s = FileStore::open(&d).unwrap();
    s.switch_to_version_2().unwrap();
    s.count_owner_rules(decisions).unwrap();
    let e = s.append_version_2(&names(&k), &k.pubkey_hex()).unwrap_err();
    assert!(
        format!("{e:?}").contains("opened for another key, or for none"),
        "{e:?}"
    );
    assert_eq!(records(&d), was);
}

#[test]
fn ra6_a_header_of_version_2_closes_the_ledger_also_beside_a_lock_that_is_still_a_file() {
    let k = key();
    let pubkey = k.pubkey_hex();
    let d = old_ledger("ra6", &k);
    let warm = FileStore::open(&d).unwrap().into_warm().unwrap();
    // a switch that was stopped between its two steps
    std::fs::write(
        d.join("ledger.id"),
        entropa_ledger::header::RECORDS_2_HEADER,
    )
    .unwrap();
    let was = records(&d);
    let mut warm = {
        let mut w = warm;
        w.release();
        w
    };
    let closed = |e: LedgerError| e == LedgerError::Verify(HOLDS_VERSION_2.into());
    assert!(closed(FileStore::open(&d).unwrap_err()), "open");
    assert!(
        closed(FileStore::open_to_append(&d).unwrap_err()),
        "to append"
    );
    assert!(
        closed(FileStore::open_to_append_as(&d, &pubkey).unwrap_err()),
        "as"
    );
    assert!(closed(warm.resume().unwrap_err()), "a warm writer");
    assert!(d.join(".lock").is_file() && records(&d) == was);
    // reading goes on, and the same step finishes the switch
    assert_eq!(FileStore::open_read_only(&d).unwrap().len(), 1);
    let mut s = FileStore::open_to_switch(&d, &pubkey).unwrap();
    s.switch_to_version_2().unwrap();
    s.count_owner_rules(decisions).unwrap();
    assert_eq!(s.append_version_2(&names(&k), &pubkey), Ok(1));
    assert!(d.join(".lock").is_dir());
}

#[test]
fn ra7_a_header_that_is_none_ends_the_opening_of_every_writer_before_anything_is_touched() {
    let k = key();
    let pubkey = k.pubkey_hex();
    let id = "ab".repeat(32);
    let sound = format!(r#"{{"log_id":"{id}","role":"node","format":3}}"#);
    let long = " ".repeat(2000);
    let mut forms: Vec<(&str, Vec<u8>)> = [
        ("empty", ""),
        ("no object", "[]"),
        ("empty object", "{}"),
        ("a line end after it", "{\"format\":4,\"records\":2}\n"),
        ("a space in it", "{\"format\": 4,\"records\":2}"),
        ("the keys turned", "{\"records\":2,\"format\":4}"),
        ("another number", "{\"format\":4,\"records\":3}"),
        ("half of it", "{\"format\":4,\"rec"),
        (
            "a log id without a role",
            "{\"log_id\":\"ab\",\"format\":3}",
        ),
        ("too long", long.as_str()),
    ]
    .map(|(n, t)| (n, t.as_bytes().to_vec()))
    .into();
    forms.push(("not text", vec![0xff, 0xfe]));
    forms.push(("a folder", vec![]));
    if cfg!(unix) {
        forms.push(("a link to nowhere", vec![]));
    }
    let all = |d: &Path| {
        let mut v: Vec<_> = std::fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().path())
            .map(|p| (p.clone(), std::fs::read(&p).ok()))
            .collect();
        v.sort();
        v
    };
    for (what, text) in &forms {
        let d = old_ledger("ra7", &k);
        let mut warm = FileStore::open(&d).unwrap().into_warm().unwrap();
        warm.release();
        // a writer that stopped in the middle of a line: an opening would move it aside
        let mut cut = records(&d);
        cut.extend_from_slice(b"00ff");
        std::fs::write(d.join("records.log"), cut).unwrap();
        let at = d.join("ledger.id");
        match *what {
            "a folder" => std::fs::create_dir(&at).unwrap(),
            "a link to nowhere" => link_to_nowhere(&at),
            _ => std::fs::write(&at, text).unwrap(),
        }
        std::fs::remove_file(d.join(".lock")).unwrap();
        let was = all(&d);
        let doors = [
            ("open", FileStore::open(&d).err()),
            ("to append", FileStore::open_to_append(&d).err()),
            ("as", FileStore::open_to_append_as(&d, &pubkey).err()),
            (
                "to append 2",
                FileStore::open_to_append_2(&d, &pubkey).err(),
            ),
            ("to switch", FileStore::open_to_switch(&d, &pubkey).err()),
            ("read-only", FileStore::open_read_only(&d).err()),
        ];
        for (door, e) in doors {
            assert!(e.is_some(), "{what}: {door} opened it");
        }
        assert_ne!(warm.resume(), Ok(true), "{what}");
        warm.release();
        assert_eq!(all(&d), was, "{what}: something was touched");
    }
    // the control: a header that names a log, and the cut line is moved aside as ever
    let d = old_ledger("ra7-sound", &k);
    let whole = records(&d);
    std::fs::write(d.join("records.log"), [&whole[..], b"00ff"].concat()).unwrap();
    std::fs::write(d.join("ledger.id"), sound).unwrap();
    assert_eq!(FileStore::open(&d).unwrap().len(), 1);
    assert_eq!(records(&d), whole);
}
#[cfg(unix)]
fn link_to_nowhere(at: &Path) {
    std::os::unix::fs::symlink("nowhere", at).unwrap();
}
#[cfg(not(unix))]
fn link_to_nowhere(_: &Path) {}
