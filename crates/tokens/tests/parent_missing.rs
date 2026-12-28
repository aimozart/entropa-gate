//! A token whose signed claims name a parent is refused when that parent is not presented (fail closed): without the parent the narrowing
//! law cannot be checked. Design A: verify_a with no parent; design C: a root that names a parent (verify_c has no way to receive one).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_tokens::{
    empty_revocations, issue_a, issue_c, narrow_a, verify_a, verify_c, Claims, Policy, Tier, Trust,
};

const NOW: u64 = 1_800_000_000;
fn claims(id: u64) -> Claims {
    Claims {
        token_id: format!("{id:032x}"),
        subject: "agent-1".into(),
        tier: Tier::T2,
        corpora: vec!["a".repeat(64)],
        actions: vec!["call_model".into(), "read_corpus".into()],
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
        ..Policy::default()
    }
}
fn world() -> (Probe, Trust, Vec<u8>) {
    let p = Probe::spawn();
    let mut t = Trust::default();
    t.add(&p.pubkey_hex());
    let rev = empty_revocations(&p, NOW);
    (p, t, rev)
}

#[test]
fn c1_a_design_a_child_presented_without_its_parent_is_denied_parent_missing() {
    let (p, t, rev) = world();
    let parent = issue_a(&p, &claims(1)).unwrap();
    let mut c = claims(2);
    c.actions = vec!["call_model".into()];
    let child = narrow_a(&p, &parent, &c).unwrap();
    // with its parent: verifies (unchanged)
    assert!(verify_a(&child, &t, &policy(), Some(&rev), Some(&parent)).is_ok());
    // without it: refused, the narrowing law cannot be checked
    assert_eq!(
        verify_a(&child, &t, &policy(), Some(&rev), None)
            .map_err(|d| d.as_str())
            .map(|v| v.token_id),
        Err("parent_missing")
    );
    // a token that names no parent still verifies without one (unchanged)
    let root = issue_a(&p, &claims(3)).unwrap();
    assert!(verify_a(&root, &t, &policy(), Some(&rev), None).is_ok());
}

#[test]
fn c2_a_design_c_root_that_names_a_parent_is_denied_parent_missing() {
    let (p, t, rev) = world();
    let mut c = claims(4);
    c.parent = Some(format!("{:032x}", 1));
    let w = issue_c(&p, &c).unwrap();
    assert_eq!(
        verify_c(&w.token, &t, &policy(), Some(&rev))
            .map_err(|d| d.as_str())
            .map(|v| v.token_id),
        Err("parent_missing")
    );
    // a root without a parent still verifies (unchanged)
    let w = issue_c(&p, &claims(5)).unwrap();
    assert_eq!(
        verify_c(&w.token, &t, &policy(), Some(&rev)).unwrap_err(),
        entropa_tokens::Deny::DesignCDisabled
    );
}
