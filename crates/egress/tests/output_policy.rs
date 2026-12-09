//! S11: the signed policy carries the output guard's settings: a top-level canary registry (strictly ascending, like registered names) and a
//! per-tier switch `output_guard`. Both are signed content; a malformed list or switch refuses the whole policy. Off by default.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_egress::eval::{policy_from_extra, DEV_KEY};
use entropa_egress::policy::{sign_dev, DevHashVerifier, Policy, PolicyError, Tier};
use serde_json::{json, Value};

fn base() -> Value {
    serde_json::from_str(&policy_from_extra(&json!({}))).unwrap()
}
fn load(v: &Value) -> Result<Policy, PolicyError> {
    Policy::parse(
        &sign_dev(&v.to_string(), DEV_KEY),
        &DevHashVerifier::new(DEV_KEY),
    )
}

#[test]
fn o6_canaries_and_the_switch_are_read_from_the_signed_policy() {
    let mut v = base();
    v["canaries"] = json!(["CANARY-ALPHA-9F3K", "CANARY-BETA-7Q2M"]);
    v["tiers"]["T1"]["output_guard"] = json!(true);
    let p = load(&v).unwrap();
    assert_eq!(p.canaries(), ["CANARY-ALPHA-9F3K", "CANARY-BETA-7Q2M"]);
    assert!(p.output_guard(Tier::T1));
    for t in [Tier::T0, Tier::T2, Tier::T3] {
        assert!(!p.output_guard(t));
    }
}

#[test]
fn o6_off_by_default_and_signed_content() {
    let none = load(&base()).unwrap();
    assert!(none.canaries().is_empty());
    for t in [Tier::T0, Tier::T1, Tier::T2, Tier::T3] {
        assert!(!none.output_guard(t));
    }
    let mut v = base();
    v["canaries"] = json!(["CANARY-ALPHA-9F3K"]);
    let a = load(&v).unwrap();
    v["canaries"] = json!(["CANARY-ALPHA-9F3L"]);
    let b = load(&v).unwrap();
    assert_ne!(a.hash(), b.hash());
    assert_ne!(a.hash(), none.hash());
    let mut v = base();
    v["tiers"]["T2"]["output_guard"] = json!(true);
    assert_ne!(load(&v).unwrap().hash(), none.hash());
    // added after signing: the signature no longer verifies
    let mut v: Value = serde_json::from_str(&policy_from_extra(&json!({}))).unwrap();
    v["canaries"] = json!(["CANARY-ALPHA-9F3K"]);
    assert_eq!(
        Policy::parse(&v.to_string(), &DevHashVerifier::new(DEV_KEY)).err(),
        Some(PolicyError::Signature)
    );
}

#[test]
fn o6_a_malformed_canary_list_or_switch_refuses_the_policy() {
    let bad_lists = [
        json!("CANARY-ALPHA-9F3K"),
        json!([1]),
        json!(["SHORT"]),
        json!(["A".repeat(129)]),
        json!(["CANARY ALPHA 9F3K"]),
        json!(["CANARY-ALPHA-9F3K\n"]),
        json!(["CANARY-\u{e9}-9F3K"]),
        json!(["CANARY-BETA-7Q2M", "CANARY-ALPHA-9F3K"]),
        json!(["CANARY-ALPHA-9F3K", "CANARY-ALPHA-9F3K"]),
        json!(["CANARY-ALPHA-9F3K", "canary-alpha-9f3k"]),
    ];
    for l in bad_lists {
        let mut v = base();
        v["canaries"] = l.clone();
        assert!(matches!(load(&v), Err(PolicyError::Invalid(_))), "{l}");
    }
    let mut v = base();
    v["canaries"] = json!((0..1001)
        .map(|i| format!("CANARY-{i:06}"))
        .collect::<Vec<_>>());
    assert!(matches!(load(&v), Err(PolicyError::Invalid(_))));
    let mut v = base();
    v["tiers"]["T1"]["output_guard"] = json!("yes");
    assert!(matches!(load(&v), Err(PolicyError::Malformed(_))));
}
