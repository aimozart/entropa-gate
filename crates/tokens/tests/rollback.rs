//! A verifier that remembers the newest revocation list it accepted from each issuer key (in memory) refuses an older list
//! from that key, so a list that drops a newer revocation cannot be swapped back in while it is still fresh: a token revoked
//! in the newer list stays refused. A list as new as the newest is accepted; an older one is refused as stale; a refusal
//! records nothing. The stateless `verify_a` keeps no such record. Synthetic keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_tokens::{
    issue_a, issue_c, issue_revocations, verify_a, verify_a_seen, verify_c_seen, Claims, Deny,
    Policy, Reason, RevocationsSeen, Tier, Trust,
};

const NOW: u64 = 1_800_000_000;

fn hex32(n: u64) -> String {
    format!("{n:032x}")
}
fn claims(id: u64) -> Claims {
    Claims {
        token_id: hex32(id),
        subject: "subject-1".into(),
        tier: Tier::T1,
        corpora: vec![format!("{:064x}", 1)],
        actions: vec!["call_model".into()],
        spend_cap: 1000,
        rate_cap: 10,
        not_before: NOW - 10,
        expiry: NOW + 600,
        audience: "node-1".into(),
        parent: None,
    }
}
fn policy() -> Policy {
    Policy {
        audience: "node-1".into(),
        now: NOW,
        skew: 30,
        max_ttl: 3600,
        rev_max_age: 300,
    }
}
fn trust_of(p: &Probe) -> Trust {
    let mut t = Trust::default();
    assert!(!t.add(&p.pubkey_hex()).is_empty());
    t
}
/// A list issued at `issued_at` revoking the tokens `ids`.
fn list(issuer: &Probe, issued_at: u64, ids: &[u64]) -> Vec<u8> {
    let e: Vec<(String, u64, Reason)> = ids
        .iter()
        .map(|i| (hex32(*i), issued_at - 5, Reason::Compromise))
        .collect();
    issue_revocations(issuer, issued_at, &e)
}

#[test]
fn rb1_after_a_list_that_revokes_a_token_an_older_fresh_list_without_it_is_refused_and_the_token_stays_refused(
) {
    let k = Probe::spawn();
    let trust = trust_of(&k);
    let seen = RevocationsSeen::default();
    let t = issue_a(&k, &claims(7)).unwrap();
    let older = list(&k, NOW - 100, &[]);
    let newer = list(&k, NOW - 50, &[7]);
    // the older list alone: the token is fine
    assert!(verify_a_seen(
        &t,
        &trust,
        &policy(),
        Some(&older),
        None,
        &RevocationsSeen::default()
    )
    .is_ok());
    // the newer list revokes it
    assert_eq!(
        verify_a_seen(&t, &trust, &policy(), Some(&newer), None, &seen).map(|v| v.token_id),
        Err(Deny::Revoked)
    );
    // the older list, still fresh, is presented again: refused, and the token is not accepted
    assert_eq!(
        verify_a_seen(&t, &trust, &policy(), Some(&older), None, &seen).map(|v| v.token_id),
        Err(Deny::RevocationStale),
        "an older list than one already accepted"
    );
    // the stateless verifier keeps no record (unchanged behaviour)
    assert!(verify_a(&t, &trust, &policy(), Some(&older), None).is_ok());
}

#[test]
fn rb2_a_list_as_new_as_the_newest_is_accepted_and_an_older_one_refused_for_each_issuer_key_apart()
{
    let (k1, k2) = (Probe::spawn(), Probe::spawn());
    let mut trust = trust_of(&k1);
    assert!(!trust.add(&k2.pubkey_hex()).is_empty());
    let seen = RevocationsSeen::default();
    let t1 = issue_a(&k1, &claims(1)).unwrap();
    let t2 = issue_a(&k2, &claims(2)).unwrap();
    let check = |t: &[u8], l: &[u8]| {
        verify_a_seen(t, &trust, &policy(), Some(l), None, &seen).map(|v| v.token_id)
    };
    assert!(check(&t1, &list(&k1, NOW - 20, &[])).is_ok());
    assert!(
        check(&t1, &list(&k1, NOW - 20, &[])).is_ok(),
        "the same issued_at again"
    );
    assert_eq!(
        check(&t1, &list(&k1, NOW - 21, &[])),
        Err(Deny::RevocationStale),
        "one second older"
    );
    // another issuer key has its own newest: an older time than k1's newest is fine for k2
    assert!(check(&t2, &list(&k2, NOW - 200, &[])).is_ok());
    assert!(
        check(&t1, &list(&k1, NOW - 10, &[])).is_ok(),
        "newer is accepted"
    );
    assert_eq!(
        check(&t1, &list(&k1, NOW - 20, &[])),
        Err(Deny::RevocationStale),
        "the old newest is now older"
    );
}

#[test]
fn rb3_a_refused_list_records_nothing() {
    let k = Probe::spawn();
    let trust = trust_of(&k);
    let seen = RevocationsSeen::default();
    let t = issue_a(&k, &claims(3)).unwrap();
    // a list from the future (past the skew) and a stale one are refused; neither may raise the newest
    let mut future = list(&k, NOW + 31, &[]);
    assert!(verify_a_seen(&t, &trust, &policy(), Some(&future), None, &seen).is_err());
    let stale = list(&k, NOW - 301, &[]);
    assert!(verify_a_seen(&t, &trust, &policy(), Some(&stale), None, &seen).is_err());
    // a list with a broken signature, claiming a late time, is refused and records nothing
    let last = future.len() - 3;
    future[last] ^= 1;
    assert!(verify_a_seen(&t, &trust, &policy(), Some(&future), None, &seen).is_err());
    // so a list at NOW - 100 is still accepted
    assert!(verify_a_seen(
        &t,
        &trust,
        &policy(),
        Some(&list(&k, NOW - 100, &[])),
        None,
        &seen
    )
    .is_ok());
    // and a token that is itself refused does not record its list's time either
    let mut c = claims(4);
    c.audience = "another-node".into();
    let wrong = issue_a(&k, &c).unwrap();
    assert!(verify_a_seen(
        &wrong,
        &trust,
        &policy(),
        Some(&list(&k, NOW - 1, &[])),
        None,
        &seen
    )
    .is_err());
    assert!(verify_a_seen(
        &t,
        &trust,
        &policy(),
        Some(&list(&k, NOW - 50, &[])),
        None,
        &seen
    )
    .is_ok());
}

#[test]
fn rb4_design_c_tokens_follow_the_same_rule() {
    let k = Probe::spawn();
    let trust = trust_of(&k);
    let seen = RevocationsSeen::default();
    let t = issue_c(&k, &claims(9)).unwrap().token;
    assert_eq!(
        verify_c_seen(&t, &trust, &policy(), Some(&list(&k, NOW - 10, &[])), &seen)
            .map(|v| v.token_id),
        Err(Deny::DesignCDisabled)
    );
    assert_eq!(
        verify_c_seen(&t, &trust, &policy(), Some(&list(&k, NOW - 11, &[])), &seen)
            .map(|v| v.token_id),
        Err(Deny::RevocationStale)
    );
}
