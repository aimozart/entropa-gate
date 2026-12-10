//! The wired runner's verdict function (entropa_egress::wired) and the gate's own egress adapter agree, case by case, on the dev prose
//! sets: the runner measures exactly what a gate tier does (decide with engine allow_then_detector and no registered names).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_egress::decide::Action;
use entropa_tiers::adapters::EgressAdapter;
use entropa_tiers::{EgressGuard, Guard};
use entropa_tokens::Tier;
use serde_json::Value;
use std::path::Path;

fn cases(set: &str, file: &str) -> Vec<Value> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../egress")
        .join(set)
        .join(file);
    std::fs::read_to_string(p)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn w1_the_wired_runner_and_the_tier_adapter_agree_on_every_dev_prose_case() {
    let adapter = EgressAdapter::new(
        entropa_egress::wired::gate_tier_policy(),
        entropa_egress::wired::DESTINATION,
        b"wired-agreement",
    );
    let mut n = 0;
    let mut disagree = Vec::new();
    for (set, file) in [
        ("eval_dev_g", "eg_clean_prose.jsonl"),
        ("eval_dev_g2", "eg_clean_names.jsonl"),
    ] {
        for c in cases(set, file) {
            let text = c["body"].as_str().unwrap();
            let wired = entropa_egress::wired::decide_text(text).action();
            let gate = adapter.check(Tier::T1, text.as_bytes()).unwrap();
            if (wired == Action::Allow) != (gate == Guard::Allow) {
                disagree.push(c["id"].as_str().unwrap().to_string());
            }
            n += 1;
        }
    }
    assert_eq!(n, 900);
    assert!(
        disagree.is_empty(),
        "{} disagreements: {:?}",
        disagree.len(),
        &disagree[..disagree.len().min(10)]
    );
}
