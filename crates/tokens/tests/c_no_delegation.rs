//! Narrowing does not bind the holder of a block token (the blocks can be deleted, all of them), so until the token carries a
//! closing proof the verifier refuses every design C token, one without blocks included.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use entropa_core::Probe;
use entropa_tokens::*;

const NOW: u64 = 1_800_000_000;

#[test]
fn nd1_every_design_c_token_is_refused_a_root_only_one_included() {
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
            actions: vec!["search".into()],
            spend_cap: 100,
            rate_cap: 60,
            not_before: NOW - 60,
            expiry: NOW + 600,
            audience: "node-1".into(),
            parent: None,
        },
    )
    .unwrap();
    let one = append_c(
        &root,
        &Narrowing {
            spend_cap: Some(1),
            ..Narrowing::default()
        },
    )
    .unwrap();
    let two = append_c(&one, &Narrowing::default()).unwrap();
    for w in [&root, &one, &two] {
        let got = verify_c(&w.token, &trust, &policy, Some(&revocations));
        let got = got.map(|v| v.chain_len).map_err(Deny::as_str);
        assert_eq!(got, Err("design_c_disabled"));
        let seen = RevocationsSeen::default();
        let got = verify_c_seen(&w.token, &trust, &policy, Some(&revocations), &seen);
        let got = got.map(|v| v.chain_len).map_err(Deny::as_str);
        assert_eq!(got, Err("design_c_disabled"));
    }
}
