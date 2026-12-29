//! A policy file with a repeated key must be refused: the reader keeps only the last value and the signature is checked on that,
//! so an earlier value can show a reader something the guard does not enforce. All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_egress::policy::{sign_dev, template_json, DevHashVerifier, Policy};

const KEY: &[u8] = b"synthetic-dev-key";

fn signed() -> String {
    sign_dev(&template_json("api.model.example"), KEY)
}

fn parses(text: &str) -> bool {
    Policy::parse(text, &DevHashVerifier::new(KEY)).is_ok()
}

#[test]
fn dk5_an_earlier_value_that_is_not_enforced_is_refused() {
    let p = signed();
    assert!(parses(&p), "control");
    // the reader of the file sees a destination list with another host first
    let hidden = format!(
        "{{\"destinations\":[{{\"host\":\"reviewed.example\"}}],{}",
        &p[1..]
    );
    assert!(!parses(&hidden));
}

#[test]
fn dk6_a_repeated_key_inside_an_object_is_refused() {
    let p = signed();
    let hidden = p.replacen(
        "\"detectors\":{",
        "\"detectors\":{\"T1\":{\"D1\":\"block\"},",
        1,
    );
    assert_ne!(hidden, p, "setup");
    assert!(!parses(&hidden));
}
