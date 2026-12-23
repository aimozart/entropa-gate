//! The verifier's lifetime cap holds for a design C root whatever its blocks say: a holder's block can move the start later or the
//! end earlier, so judging the cap on the narrowed window alone would let a root issued for longer than the cap be used in any
//! cap-long window of its lifetime. Synthetic keys and values only; expected results written by hand.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_tokens::{append_c, issue_c, verify_c, Claims, Deny, Narrowing, Policy, Tier, Trust};

const NOW: u64 = 1_800_000_000;
const YEAR: u64 = 365 * 86_400;

fn claims(expiry: u64) -> Claims {
    Claims {
        token_id: "e".repeat(32),
        subject: "agent-7".into(),
        tier: Tier::T2,
        corpora: vec!["a".repeat(64)],
        actions: vec!["search".into()],
        spend_cap: 5_000,
        rate_cap: 60,
        not_before: NOW - 10,
        expiry,
        audience: "node-1".into(),
        parent: None,
    }
}

fn window(not_before: u64, expiry: u64) -> Narrowing {
    Narrowing {
        tier: None,
        corpora: None,
        actions: None,
        spend_cap: None,
        rate_cap: None,
        not_before: Some(not_before),
        expiry: Some(expiry),
    }
}

fn world(now: u64) -> (Probe, Trust, Policy) {
    let p = Probe::spawn();
    let mut t = Trust::default();
    t.add(&p.pubkey_hex());
    let pol = Policy {
        audience: "node-1".into(),
        now,
        ..Policy::default()
    };
    (p, t, pol)
}

#[test]
fn rt1_a_root_over_the_cap_is_refused_even_when_a_block_shrinks_the_window() {
    let later = NOW + YEAR - 100;
    let (p, t, pol) = world(later);
    let w = issue_c(&p, &claims(NOW + YEAR)).unwrap();
    let rev = entropa_tokens::empty_revocations(&p, later);
    assert_eq!(
        verify_c(&w.token, &t, &pol, Some(&rev)).unwrap_err(),
        Deny::TtlTooLong,
        "the root alone"
    );
    // the holder narrows the window to the last 30 minutes of the root's year
    let w2 = append_c(&w, &window(NOW + YEAR - 1800, NOW + YEAR)).unwrap();
    assert_eq!(
        verify_c(&w2.token, &t, &pol, Some(&rev)).unwrap_err(),
        Deny::TtlTooLong,
        "after a block that shrinks the window"
    );
}

#[test]
fn rt2_a_root_within_the_cap_with_blocks_still_verifies() {
    let (p, t, pol) = world(NOW);
    let w = issue_c(&p, &claims(NOW + 3000)).unwrap();
    let rev = entropa_tokens::empty_revocations(&p, NOW);
    let w2 = append_c(&w, &window(NOW - 5, NOW + 600)).unwrap();
    let v = verify_c(&w2.token, &t, &pol, Some(&rev)).unwrap();
    assert_eq!((v.claims.not_before, v.claims.expiry), (NOW - 5, NOW + 600));
    // a block that narrows other fields only leaves the window as the root has it
    let w3 = append_c(
        &w,
        &Narrowing {
            spend_cap: Some(10),
            ..window(NOW - 10, NOW + 3000)
        },
    )
    .unwrap();
    let v = verify_c(&w3.token, &t, &pol, Some(&rev)).unwrap();
    assert_eq!((v.claims.spend_cap, v.claims.expiry), (10, NOW + 3000));
}
