//! A holder of a narrowed block token must not get the wider token back by deleting blocks.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use entropa_core::Probe;
use entropa_tokens::canon::{parse, write, Json};
use entropa_tokens::*;

const NOW: u64 = 1_800_000_000;

/// The token with its last `n` blocks deleted: no key and no signing is needed.
fn without_last(token: &[u8], n: usize) -> Vec<u8> {
    let Json::Object(mut top) = parse(token).unwrap() else {
        panic!("not an object");
    };
    let blocks = top.iter_mut().find(|(k, _)| k == "blocks").unwrap();
    let Json::Array(list) = &mut blocks.1 else {
        panic!("no blocks");
    };
    list.truncate(list.len() - n);
    write(&Json::Object(top))
}

#[test]
fn bs1_deleting_the_narrowing_blocks_is_refused() {
    let issuer = Probe::spawn();
    let mut trust = Trust::default();
    trust.add(&issuer.pubkey_hex());
    let revocations = empty_revocations(&issuer, NOW);
    let policy = Policy {
        audience: "node-1".into(),
        now: NOW,
        ..Policy::default()
    };
    let root = issue_c(
        &issuer,
        &Claims {
            token_id: "d".repeat(32),
            subject: "agent-9".into(),
            tier: Tier::T2,
            corpora: vec!["a".repeat(64)],
            actions: vec!["cite_check".into(), "search".into()],
            spend_cap: 5_000_000,
            rate_cap: 60,
            not_before: NOW - 60,
            expiry: NOW + 600,
            audience: "node-1".into(),
            parent: None,
        },
    )
    .unwrap();
    let narrowed = append_c(
        &root,
        &Narrowing {
            tier: Some(Tier::T0),
            actions: Some(vec!["search".into()]),
            spend_cap: Some(1),
            ..Narrowing::default()
        },
    )
    .unwrap();
    let got = verify_c(&narrowed.token, &trust, &policy, Some(&revocations)).unwrap();
    assert_eq!(
        (got.claims.spend_cap, got.claims.tier),
        (1, Tier::T0),
        "control"
    );

    let stripped = without_last(&narrowed.token, 1);
    let got = verify_c(&stripped, &trust, &policy, Some(&revocations));
    assert!(
        got.is_err(),
        "the delegate got the parent's rights back: {:?}",
        got.map(|v| v.claims)
    );
}
