//! The node refuses model fields the ledger reader would refuse (a model id that is not a 1 to 64 character token, a count
//! or cost above 2^53 - 1), before anything is signed or written; values at the bounds are written and the ledger verifies.
//! Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_nodecore::{council_event, decision_fields, NodeError};

const PK: &str = "00";
const MAX_SAFE: u64 = (1 << 53) - 1;

fn decision(model_id: &str, input: u64, output: u64, cost: u64) -> String {
    serde_json::json!({
        "label": "nl_query", "decision": "allow", "reason": "guard_passed", "input": "q", "output": "a",
        "run_id": "run-1", "provider": "vertex", "model_id": model_id,
        "input_tokens": input, "output_tokens": output, "cost_micro_usd": cost, "ts": 1_800_000_000u64,
    })
    .to_string()
}

fn council(model_id: &str, input: u64, output: u64, cost: u64) -> String {
    serde_json::json!({
        "label": "council_session", "actor": "scheduler-agent", "decision": "info", "reason": "none",
        "subject": "synthetic subject", "session_id": "session-1", "provider": "vertex", "model_id": model_id,
        "input_tokens": input, "output_tokens": output, "cost_micro_usd": cost, "ts": 1_800_000_000u64,
    })
    .to_string()
}

fn refused(r: Result<entropa_ledger::EventFields, NodeError>) -> bool {
    matches!(r, Err(NodeError::Invalid(_)))
}

#[test]
fn f1_a_model_id_that_is_not_a_short_token_is_refused() {
    for bad in ["", "gemini 3.8 flash", "modèle", "a\nb", &"m".repeat(65)] {
        assert!(
            refused(decision_fields(&decision(bad, 1, 1, 1), PK)),
            "decision {bad:?}"
        );
        assert!(
            refused(council_event(&council(bad, 1, 1, 1), PK)),
            "council {bad:?}"
        );
    }
}

#[test]
fn f2_counts_and_cost_above_2_53_are_refused() {
    let big = MAX_SAFE + 1;
    for (i, o, c) in [(big, 1, 1), (1, big, 1), (1, 1, big), (u64::MAX, 1, 1)] {
        assert!(
            refused(decision_fields(&decision("m", i, o, c), PK)),
            "decision {i} {o} {c}"
        );
        assert!(
            refused(council_event(&council("m", i, o, c), PK)),
            "council {i} {o} {c}"
        );
    }
}

#[test]
fn f3_values_at_the_bounds_are_accepted() {
    let top = "m".repeat(64);
    assert!(decision_fields(&decision(&top, MAX_SAFE, MAX_SAFE, MAX_SAFE), PK).is_ok());
    assert!(council_event(&council(&top, MAX_SAFE, MAX_SAFE, MAX_SAFE), PK).is_ok());
}
