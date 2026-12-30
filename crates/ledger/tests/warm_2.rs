//! The warm writer of a ledger of version 2 records: it asks what the store asks, and keeps the count of the rules. Synthetic data,
//! test keys.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, dead_code)]
mod common;
#[path = "common/v2.rs"]
mod v2;
use entropa_core::anchor::{sign_v2, AnyCheckpoint};
use entropa_core::Probe;
use entropa_ledger::*;

fn key() -> Probe {
    Probe::from_signing_key_hex(&"2d".repeat(32)).unwrap()
}
fn decisions(k: Kind) -> bool {
    k == Kind::PlatinumDecision
}
/// A checkpoint of `k` over every record of the writer.
fn cover(w: &mut WarmWriter, k: &Probe) {
    let Some(AnyCheckpoint::V2(p)) = w.last_checkpoint() else {
        panic!("a version 2 checkpoint")
    };
    let (counter, prev, ts) = (p.counter + 1, p.chain_digest(), p.timestamp);
    let cp = sign_v2(k, counter, &prev, &w.root().unwrap(), w.len(), ts).unwrap();
    w.put_checkpoint_v2(&cp).unwrap();
}

#[test]
fn ww1_a_warm_writer_of_version_2_asks_what_the_store_asks_and_keeps_the_count() {
    let k = key();
    let pubkey = k.pubkey_hex();
    let d = common::tmpdir("ww1");
    v2::put(&d, &k, &[v2::old_decision(&k, 1)]);
    let closed =
        |r: Result<usize, LedgerError>| r == Err(LedgerError::Verify(HOLDS_VERSION_2.into()));
    // not of a ledger that still takes version 1 records
    let mut s = FileStore::open_to_switch(&d, &pubkey).unwrap();
    s.count_owner_rules(decisions).unwrap();
    assert!(s.into_warm_2().is_err());
    let mut s = FileStore::open_to_switch(&d, &pubkey).unwrap();
    s.switch_to_version_2().unwrap();
    drop(s);
    v2::write(
        &d,
        &[v2::record(
            &k,
            &v2::names(&k, "decisions", Some("acme"), false),
        )],
        &[],
    );
    v2::cover(&d, &k);
    // nor before its rules are counted
    let s = FileStore::open_to_append_2(&d, &pubkey).unwrap();
    assert!(s.into_warm_2().is_err());
    let mut s = FileStore::open_to_append_2(&d, &pubkey).unwrap();
    s.count_owner_rules(decisions).unwrap();
    let w = s.into_warm_2();
    assert!(w.is_ok(), "{:?}", w.err());
    let mut w = w.unwrap();
    let one = |label: &str| v2::record(&k, &v2::decision(&k, 1, Some("acme"), false, label));
    let was = std::fs::read(d.join("records.log")).unwrap();
    let other = Probe::from_signing_key_hex(&"2e".repeat(32)).unwrap();
    let foreign = v2::record(
        &other,
        &v2::decision(&other, 1, Some("acme"), false, "chat"),
    );
    for r in [
        one("x-a"),
        foreign.clone(),
        v2::old_decision(&k, 2),
        b"none".to_vec(),
    ] {
        assert!(w.append_version_2(&r, &pubkey).is_err());
    }
    assert!(w.append_version_2(&foreign, &other.pubkey_hex()).is_err());
    assert!(closed(w.append(&v2::old_decision(&k, 2))));
    assert!(
        w.append(&one("chat")).is_err(),
        "not by the append of version 1"
    );
    assert!(std::fs::read(d.join("records.log")).unwrap() == was);
    // a word it takes itself is known to the next record
    let word = v2::record(&k, &v2::word(&k, "label", "x-a", None));
    assert_eq!(w.append_version_2(&word, &pubkey), Ok(2));
    cover(&mut w, &k);
    w.release();
    assert!(
        w.append_version_2(&one("x-a"), &pubkey).is_err(),
        "without the lock"
    );
    // the lock is that of a closed ledger, and others are kept out while it is held
    assert_eq!(w.resume(), Ok(true));
    assert!(FileStore::open_to_append_2(&d, &pubkey).is_err());
    assert_eq!(w.append_version_2(&one("x-a"), &pubkey), Ok(3));
    cover(&mut w, &k);
    assert_eq!(w.owner_rules().unwrap().seen(), 4);
    w.release();
    let s = FileStore::open_read_only(&d).unwrap();
    assert_eq!((s.len(), s.owner_rules(decisions).unwrap().seen()), (4, 4));
    // a header that went is a changed ledger
    std::fs::rename(d.join("ledger.id"), d.join("gone")).unwrap();
    assert_ne!(w.resume(), Ok(true));
}

#[test]
fn ww2_a_warm_writer_of_version_1_takes_no_version_2_record_by_the_new_call_either() {
    let k = key();
    let d = common::tmpdir("ww2");
    v2::put(&d, &k, &[v2::old_decision(&k, 1)]);
    let mut w = FileStore::open(&d).unwrap().into_warm().unwrap();
    assert!(w.owner_rules().is_none());
    let names = v2::record(&k, &v2::names(&k, "decisions", Some("acme"), false));
    let e = w.append_version_2(&names, &k.pubkey_hex()).unwrap_err();
    assert!(
        format!("{e:?}").contains("not closed to version 1"),
        "{e:?}"
    );
    assert_eq!(FileStore::open_read_only(&d).unwrap().len(), 1);
}
