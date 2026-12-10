//! S9: a tier may pin one embedded detector model in the signed policy (id, kind, sha256 of the model file, time budget). The pin is signed content:
//! it changes the policy hash, and a malformed pin refuses the whole policy (fail closed). No pin is the default and changes nothing.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_egress::eval::{policy_from_extra, DEV_KEY};
use entropa_egress::policy::{
    sign_dev, DetectorKind, DetectorPin, DevHashVerifier, Policy, PolicyError, Tier,
};
use serde_json::{json, Value};

const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn base() -> Value {
    serde_json::from_str(&policy_from_extra(&json!({}))).unwrap()
}
fn load_policy(text: &str) -> Result<Policy, PolicyError> {
    Policy::parse(text, &DevHashVerifier::new(DEV_KEY))
}
fn with_pin(tier: &str, pin: Value) -> Result<Policy, PolicyError> {
    let mut v = base();
    v["tiers"][tier]["detector"] = pin;
    load_policy(&sign_dev(&v.to_string(), DEV_KEY))
}
fn pin() -> Value {
    json!({"id": "e1-test", "kind": "encoder", "sha256": SHA, "budget_ms": 500})
}

#[test]
fn p1_a_signed_pin_is_read_for_its_tier_only() {
    let p = with_pin("T2", pin()).unwrap();
    assert_eq!(
        p.detector_pin(Tier::T2),
        Some(&DetectorPin {
            id: "e1-test".into(),
            kind: DetectorKind::Encoder,
            sha256: SHA.into(),
            budget_ms: 500,
        })
    );
    for t in [Tier::T0, Tier::T1, Tier::T3] {
        assert_eq!(p.detector_pin(t), None);
    }
    let mut j = pin();
    j["kind"] = json!("judge");
    assert_eq!(
        with_pin("T1", j)
            .unwrap()
            .detector_pin(Tier::T1)
            .unwrap()
            .kind,
        DetectorKind::Judge
    );
}

#[test]
fn p2_without_a_pin_nothing_changes() {
    let p = load_policy(&policy_from_extra(&json!({}))).unwrap();
    for t in [Tier::T0, Tier::T1, Tier::T2, Tier::T3] {
        assert_eq!(p.detector_pin(t), None);
    }
}

#[test]
fn p3_the_pin_is_signed_content() {
    let a = with_pin("T2", pin()).unwrap();
    let mut j = pin();
    j["sha256"] = json!(format!("1{}", &SHA[1..]));
    let b = with_pin("T2", j).unwrap();
    let none = load_policy(&policy_from_extra(&json!({}))).unwrap();
    assert_ne!(a.hash(), b.hash());
    assert_ne!(a.hash(), none.hash());
    // a pin added after signing does not verify
    let mut v: Value = serde_json::from_str(&policy_from_extra(&json!({}))).unwrap();
    v["tiers"]["T2"]["detector"] = pin();
    assert_eq!(
        load_policy(&v.to_string()).err(),
        Some(PolicyError::Signature)
    );
}

#[test]
fn p4_a_malformed_pin_refuses_the_whole_policy() {
    let bad: Vec<(&str, Value)> = vec![
        ("sha256", json!("ABCDEF")),
        ("sha256", json!(SHA.to_uppercase())),
        ("sha256", json!(format!("{SHA}0"))),
        ("sha256", json!(format!("g{}", &SHA[1..]))),
        ("kind", json!("oracle")),
        ("budget_ms", json!(0)),
        ("budget_ms", json!(10_001)),
        ("id", json!("")),
        ("id", json!("E1 test")),
        ("id", json!("a".repeat(65))),
    ];
    for (k, val) in bad {
        let mut j = pin();
        j[k] = val.clone();
        assert!(
            matches!(with_pin("T2", j), Err(PolicyError::Invalid(_))),
            "{k}={val}"
        );
    }
    // a missing field or an unknown field is a malformed policy
    let mut j = pin();
    j.as_object_mut().unwrap().remove("budget_ms");
    assert!(matches!(with_pin("T2", j), Err(PolicyError::Malformed(_))));
    let mut j = pin();
    j["url"] = json!("https://example.invalid/model");
    assert!(matches!(with_pin("T2", j), Err(PolicyError::Malformed(_))));
}
