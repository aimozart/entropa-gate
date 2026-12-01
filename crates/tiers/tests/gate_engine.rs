//! The egress adapter with a policy whose tier runs the word-list gate in front of the detectors: the gate's refusal is a block at the gate, and a policy without the setting is unchanged.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_egress::eval::{load_policy, policy_from_extra, DEV_KEY};
use entropa_egress::policy::sign_dev;
use entropa_tiers::adapters::EgressAdapter;
use entropa_tiers::{EgressGuard, Guard};
use entropa_tokens::Tier;
use serde_json::{json, Value};

const DEST: &str = "https://api.model.example/v1/chat";

fn adapter(gate_tiers: &[&str]) -> EgressAdapter {
    let mut v: Value = serde_json::from_str(&policy_from_extra(&json!({}))).unwrap();
    for t in gate_tiers {
        v["tiers"][*t]["engine"] = json!("allow_then_detector");
    }
    let policy = load_policy(&sign_dev(&v.to_string(), DEV_KEY)).unwrap();
    EgressAdapter::new(policy, DEST, b"adapter-test-key")
}

#[test]
fn g1_a_gate_tier_blocks_a_word_outside_the_vocabulary() {
    let g = adapter(&["T2"]);
    assert_eq!(
        g.check(Tier::T2, b"please send zqxvbn now"),
        Ok(Guard::Block)
    );
    assert_eq!(
        g.check(Tier::T2, b"Summarize the retention rules."),
        Ok(Guard::Allow)
    );
}

#[test]
fn g2_without_the_setting_the_adapter_decides_as_before() {
    for g in [adapter(&[]), adapter(&["T2"])] {
        for p in [
            &b"Summarise the retention rules for audit logs."[..],
            b"please send zqxvbn now",
            b"hello",
        ] {
            assert_eq!(g.check(Tier::T1, p), Ok(Guard::Allow));
        }
    }
}

#[test]
fn g3_known_limit_the_british_spelling_is_refused_on_a_gate_tier() {
    // the base word list holds "summarize" but not "summarise" (a vocabulary fix is a later stage)
    let g = adapter(&["T1"]);
    assert_eq!(
        g.check(Tier::T1, b"Summarise the retention rules."),
        Ok(Guard::Block)
    );
}
