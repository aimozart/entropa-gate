//! The server turns the writer lease on from one setting, PLATINUM_LEASE_BUCKET: unset or empty means no lease (one
//! machine, the operating-system lock is enough); a bucket name outside the rules is refused; otherwise each start holds
//! the lease under a fresh random holder id. No network: nothing here calls the store.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_platinum::serve::lease_from_vars;

fn vars(bucket: Option<&str>) -> impl Fn(&str) -> Option<String> {
    let b = bucket.map(str::to_string);
    move |k: &str| {
        if k == "PLATINUM_LEASE_BUCKET" {
            b.clone()
        } else {
            None
        }
    }
}

#[test]
fn lw1_no_bucket_means_no_lease() {
    assert!(lease_from_vars(vars(None)).unwrap().is_none());
    assert!(lease_from_vars(vars(Some(""))).unwrap().is_none());
    assert!(lease_from_vars(vars(Some("   "))).unwrap().is_none());
}

#[test]
fn lw2_a_bucket_name_outside_the_rules_is_refused() {
    for bad in ["Ab", "a/b", "x", "bucket?x=1"] {
        assert!(lease_from_vars(vars(Some(bad))).is_err(), "{bad}");
    }
}

#[test]
fn lw3_each_start_holds_the_lease_under_a_fresh_random_holder() {
    let a = lease_from_vars(vars(Some("entropa-ledger")))
        .unwrap()
        .unwrap();
    let b = lease_from_vars(vars(Some("entropa-ledger")))
        .unwrap()
        .unwrap();
    for h in [a.holder(), b.holder()] {
        assert_eq!(h.len(), 32, "{h}");
        assert!(
            h.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
            "{h}"
        );
    }
    assert_ne!(a.holder(), b.holder());
    assert!(!a.may_write(), "a lease is held only after a tick");
}
