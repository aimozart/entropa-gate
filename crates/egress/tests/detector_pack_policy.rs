//! A tier may pin a detector pack by the sha256 of its signed manifest (`detector_pack`), next to the model pin (`detector`). The pack pin
//! is signed content like the model pin; a malformed value, or a pack pin on a tier without a model pin, refuses the whole policy. No pack
//! pin is the default and changes nothing.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_egress::eval::{policy_from_extra, DEV_KEY};
use entropa_egress::policy::{sign_dev, DevHashVerifier, Policy, PolicyError, Tier};
use serde_json::{json, Value};

const MODEL_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const PACK_SHA: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

fn base() -> Value {
    serde_json::from_str(&policy_from_extra(&json!({}))).unwrap()
}
fn load_policy(text: &str) -> Result<Policy, PolicyError> {
    Policy::parse(text, &DevHashVerifier::new(DEV_KEY))
}
fn pin() -> Value {
    json!({"id": "e1-test", "kind": "encoder", "sha256": MODEL_SHA, "budget_ms": 500})
}
/// The base policy with a model pin on `tier` (when `with_model_pin`) and `detector_pack` set to `pack`, signed.
fn with_pack(tier: &str, with_model_pin: bool, pack: Value) -> Result<Policy, PolicyError> {
    let mut v = base();
    if with_model_pin {
        v["tiers"][tier]["detector"] = pin();
    }
    v["tiers"][tier]["detector_pack"] = pack;
    load_policy(&sign_dev(&v.to_string(), DEV_KEY))
}

#[test]
fn k1_a_signed_pack_pin_is_read_for_its_tier_only() {
    let p = with_pack("T2", true, json!(PACK_SHA)).expect("a valid pack pin loads");
    assert_eq!(p.detector_pack(Tier::T2), Some(PACK_SHA));
    for t in [Tier::T0, Tier::T1, Tier::T3] {
        assert_eq!(p.detector_pack(t), None, "{t:?}");
    }
}

#[test]
fn k2_without_a_pack_pin_nothing_changes() {
    let p = load_policy(&policy_from_extra(&json!({}))).unwrap();
    for t in [Tier::T0, Tier::T1, Tier::T2, Tier::T3] {
        assert_eq!(p.detector_pack(t), None);
    }
}

#[test]
fn k3_a_malformed_pack_pin_refuses_the_whole_policy() {
    for bad in [
        json!(PACK_SHA.to_uppercase()),
        json!(&PACK_SHA[..63]),
        json!(format!("{PACK_SHA}0")),
        json!(format!("zz{}", &PACK_SHA[2..])),
        json!(""),
    ] {
        assert!(
            matches!(
                with_pack("T2", true, bad.clone()),
                Err(PolicyError::Invalid(_))
            ),
            "{bad}"
        );
    }
    for bad in [
        json!(5),
        json!(null),
        json!([PACK_SHA]),
        json!({"sha256": PACK_SHA}),
    ] {
        assert!(with_pack("T2", true, bad.clone()).is_err(), "{bad}");
    }
}

#[test]
fn k4_a_pack_pin_without_a_model_pin_on_the_same_tier_is_refused() {
    assert!(matches!(
        with_pack("T2", false, json!(PACK_SHA)),
        Err(PolicyError::Invalid(_))
    ));
}

#[test]
fn k5_the_pack_pin_is_signed_content() {
    let a = with_pack("T2", true, json!(PACK_SHA)).unwrap();
    let b = with_pack("T2", true, json!(MODEL_SHA)).unwrap();
    assert_ne!(a.hash(), b.hash(), "the pack pin changes the policy hash");
    // signed with one pack pin, then the pin is edited: the signature no longer holds
    let mut v = base();
    v["tiers"]["T2"]["detector"] = pin();
    v["tiers"]["T2"]["detector_pack"] = json!(PACK_SHA);
    let mut signed: Value = serde_json::from_str(&sign_dev(&v.to_string(), DEV_KEY)).unwrap();
    signed["tiers"]["T2"]["detector_pack"] = json!(MODEL_SHA);
    assert!(matches!(
        load_policy(&signed.to_string()),
        Err(PolicyError::Signature)
    ));
}
