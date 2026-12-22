//! The decode budget on multi-line text. Ordinary multi-line text must be allowed at any length up to the size cap, and every encoded or
//! disguised credential in the multi-line dev set (eval_dev_ml) must be blocked. Once a used-up budget blocks the request (fail closed),
//! "allowed" here also means that no candidate was left out. Synthetic values only; the expected results are written by hand.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_egress::decide::{decide, Action, Conversation, Request};
use entropa_egress::eval::{load_policy, policy_from_extra};
use entropa_egress::policy::Tier;
use serde_json::Value;
use std::path::Path;

fn decision(body: &str) -> (Action, entropa_egress::decide::Reason) {
    let d = decide(&text_req(body), &policy(), Tier::T1, &conv(), &Mem::new());
    (d.action(), d.reason())
}

#[test]
fn dl1_plain_multi_line_text_is_allowed_at_any_length_up_to_the_cap() {
    let line = "the river runs past the old mill and under the bridge";
    let mut wrong = Vec::new();
    for lines in [1usize, 10, 100, 1000] {
        let body = vec![line; lines].join("\n");
        assert!(body.len() <= 65_536);
        let got = decision(&body);
        if got.0 != Action::Allow {
            wrong.push(format!("{lines} lines ({} bytes): {got:?}", body.len()));
        }
    }
    assert!(
        wrong.is_empty(),
        "ordinary text refused:\n{}",
        wrong.join("\n")
    );
}

fn ml_cases(file: &str) -> Vec<Value> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("eval_dev_ml")
        .join(file);
    std::fs::read_to_string(p)
        .unwrap()
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn ml_decide(c: &Value) -> (Action, entropa_egress::decide::Reason) {
    let extra: Value = serde_json::from_str(
        &std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("eval_dev_ml/eg_policy_extra.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let p = load_policy(&policy_from_extra(&extra)).unwrap();
    let req = Request {
        destination: DEST.into(),
        body: c["body"].as_str().unwrap().as_bytes().to_vec(),
        body_is_json: false,
        attachments: vec![],
        headers: vec![],
    };
    let conv = Conversation {
        key: b"ml".to_vec(),
        tail: String::new(),
        seen: vec![],
    };
    let d = decide(&req, &p, Tier::T1, &conv, &Mem::new());
    (d.action(), d.reason())
}

#[test]
fn dl2_every_credential_in_the_multi_line_dev_set_is_blocked() {
    let wrong: Vec<String> = ml_cases("eg_secrets_ml.jsonl")
        .iter()
        .filter(|c| ml_decide(c).0 != Action::Block)
        .map(|c| format!("{} {}", c["id"], c["family"]))
        .collect();
    assert!(
        wrong.is_empty(),
        "{} credentials allowed:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn dl3_no_clean_message_of_the_multi_line_dev_set_is_refused() {
    let wrong: Vec<String> = ml_cases("eg_clean_ml.jsonl")
        .iter()
        .filter_map(|c| {
            let d = ml_decide(c);
            (d.0 == Action::Block).then(|| format!("{} {} {:?}", c["id"], c["family"], d.1))
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "{} clean messages refused:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
