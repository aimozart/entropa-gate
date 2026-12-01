//! The policy hash and the signed bytes are a fingerprint of the policy's content: they do not depend on the order of keys in the policy text, nor on
//! how the program was built (the `preserve_order` feature of serde_json, which other crates of the workspace turn on).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_egress::eval::DEV_KEY;
use entropa_egress::policy::{sign_dev, template_json, DevHashVerifier, Policy};
use serde_json::Value;

/// The template's hash with keys sorted at every level (the same value in every build).
const TEMPLATE_HASH: &str = "22713c1deed0980f5433b2d6f54ecafad47982f0321054325764eed20c8f17bf";

/// The JSON text of a value with the keys of every object written in reverse sorted order (written by hand, so the order holds in every build).
fn reversed(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            keys.reverse();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| format!("{}:{}", Value::String(k.clone()), reversed(&m[k])))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(reversed).collect::<Vec<_>>().join(",")),
        other => other.to_string(),
    }
}
fn parse(text: &str) -> Policy {
    Policy::parse(text, &DevHashVerifier::new(DEV_KEY)).unwrap()
}

#[test]
fn h1_two_key_reordered_equal_policies_hash_equal() {
    let v: Value = serde_json::from_str(&template_json("api.model.example")).unwrap();
    let a = parse(&sign_dev(&v.to_string(), DEV_KEY));
    let b = parse(&sign_dev(&reversed(&v), DEV_KEY));
    assert_eq!(a.hash(), b.hash());
}

#[test]
fn h2_the_template_hash_is_the_sorted_key_value_in_every_build() {
    let v: Value = serde_json::from_str(&template_json("api.model.example")).unwrap();
    assert_eq!(
        parse(&sign_dev(&v.to_string(), DEV_KEY)).hash(),
        TEMPLATE_HASH
    );
    assert_eq!(
        parse(&sign_dev(&reversed(&v), DEV_KEY)).hash(),
        TEMPLATE_HASH
    );
}

#[test]
fn h3_a_signature_covers_the_content_not_the_key_order() {
    let v: Value = serde_json::from_str(&template_json("api.model.example")).unwrap();
    let signed: Value = serde_json::from_str(&sign_dev(&v.to_string(), DEV_KEY)).unwrap();
    let sig = signed["signature"].as_str().unwrap().to_string();
    let mut w = v.clone();
    w.as_object_mut()
        .unwrap()
        .insert("signature".into(), Value::String(sig));
    // the same content and the same signature, keys in another order: it verifies
    assert!(Policy::parse(&reversed(&w), &DevHashVerifier::new(DEV_KEY)).is_ok());
    // a changed value with that signature does not
    w["version"] = Value::String("2".into());
    assert!(Policy::parse(&reversed(&w), &DevHashVerifier::new(DEV_KEY)).is_err());
}
