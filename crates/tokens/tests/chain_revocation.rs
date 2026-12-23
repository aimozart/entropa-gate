//! Revoking a design A token must stop every token narrowed from it, also two levels down. The issuer can narrow a token that is itself
//! narrowed (root -> parent -> child); a child is verified with its parent only, so the root's revocation must still reach it.
//! Synthetic keys and values only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_tokens::{issue_a, narrow_a, verify_a, Claims, Policy, Tier, Trust};

const NOW: u64 = 1_800_000_000;
fn claims(id: &str) -> Claims {
    Claims {
        token_id: id.repeat(32)[..32].to_string(),
        subject: "agent-7".into(),
        tier: Tier::T2,
        corpora: vec!["a".repeat(64)],
        actions: vec!["search".into()],
        spend_cap: 5_000,
        rate_cap: 60,
        not_before: NOW - 10,
        expiry: NOW + 600,
        audience: "node-1".into(),
        parent: None,
    }
}

#[test]
fn cr1_revoking_the_root_stops_a_grandchild() {
    let p = Probe::spawn();
    let mut t = Trust::default();
    t.add(&p.pubkey_hex());
    let policy = Policy {
        audience: "node-1".into(),
        now: NOW,
        ..Policy::default()
    };
    let root = issue_a(&p, &claims("a")).unwrap();
    let parent = narrow_a(&p, &root, &claims("b")).unwrap();
    // the issuer signs a grandchild directly (a narrowing of a narrowed token is refused by narrow_a, but a signed one may exist)
    let child = issue_a(
        &p,
        &Claims {
            parent: Some(claims("b").token_id),
            ..claims("c")
        },
    )
    .unwrap();
    // control: before any revocation the root and its direct child verify
    let empty = entropa_tokens::empty_revocations(&p, NOW);
    assert!(verify_a(&root, &t, &policy, Some(&empty), None).is_ok());
    assert!(verify_a(&parent, &t, &policy, Some(&empty), Some(&root)).is_ok());
    let revoked = entropa_tokens::issue_revocations(
        &p,
        NOW,
        &[(
            claims("a").token_id,
            NOW - 5,
            entropa_tokens::Reason::Compromise,
        )],
    );
    // the root and its direct child are refused
    assert!(verify_a(&root, &t, &policy, Some(&revoked), None).is_err());
    assert!(verify_a(&parent, &t, &policy, Some(&revoked), Some(&root)).is_err());
    // the grandchild must be refused too (it is refused for the one-level rule as well; cr2 holds that rule on its own)
    let got = verify_a(&child, &t, &policy, Some(&revoked), Some(&parent));
    assert!(
        got.is_err(),
        "a grandchild of a revoked root still verifies: {got:?}"
    );
}

#[test]
fn cr2_design_a_narrows_one_level_only() {
    let p = Probe::spawn();
    let mut t = Trust::default();
    t.add(&p.pubkey_hex());
    let policy = Policy {
        audience: "node-1".into(),
        now: NOW,
        ..Policy::default()
    };
    let empty = entropa_tokens::empty_revocations(&p, NOW);
    let root = issue_a(&p, &claims("a")).unwrap();
    let parent = narrow_a(&p, &root, &claims("b")).unwrap();
    // the issuer refuses to narrow a token that is itself narrowed
    assert!(
        narrow_a(&p, &parent, &claims("c")).is_err(),
        "a narrowing of a narrowed token was made"
    );
    // a signed grandchild is refused by the verifier even with no revocation: its parent names a parent of its own
    let child = issue_a(
        &p,
        &Claims {
            parent: Some(claims("b").token_id),
            ..claims("c")
        },
    )
    .unwrap();
    assert_eq!(
        verify_a(&child, &t, &policy, Some(&empty), Some(&parent)).unwrap_err(),
        entropa_tokens::Deny::ParentMissing
    );
}
