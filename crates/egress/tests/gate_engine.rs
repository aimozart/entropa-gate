//! The per-tier engine setting: a tier of the signed policy may run the word-list gate (module `allow`) in front of the detectors.
//! A policy without the field behaves exactly as before; a refusal of the gate is a whole block with the closed reason `not_allowlisted`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_egress::decide::{
    decide, decide_with_fault, sha256_hex, Action, Conversation, Fault, Reason, Request,
};
use entropa_egress::eval::{load_policy, policy_from_extra, run_case_with, Pipeline, DEV_KEY};
use entropa_egress::policy::{sign_dev, template_json, DevHashVerifier, Policy, PolicyError, Tier};
use entropa_egress::record::{EvidenceRequest, RecordSink};
use entropa_egress::send::{send_with, SendError};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::path::{Path, PathBuf};

const HOST: &str = "api.model.example";
const DEST: &str = "https://api.model.example/v1/chat";
const DEV_SETS: [&str; 5] = [
    "eval_dev",
    "eval_dev_c",
    "eval_dev_d",
    "eval_dev_e",
    "eval_dev_f",
];

#[derive(Default)]
struct Sink(RefCell<Vec<EvidenceRequest>>);
impl RecordSink for Sink {
    fn emit(&self, r: &EvidenceRequest) -> Result<(), String> {
        self.0.borrow_mut().push(r.clone());
        Ok(())
    }
}

fn dir(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(name)
}
fn extra_of(set: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(dir(set).join("eg_policy_extra.json")).unwrap())
        .unwrap()
}
fn cases(set: &str, file: &str) -> Vec<Value> {
    std::fs::read_to_string(dir(set).join(file))
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}
/// The template policy with `engine` set on the named tiers, signed with the dev key.
fn policy_with(engines: &[(&str, &str)]) -> Result<Policy, PolicyError> {
    let mut v: Value = serde_json::from_str(&template_json(HOST)).unwrap();
    for (t, e) in engines {
        v["tiers"][*t]["engine"] = json!(e);
    }
    Policy::parse(
        &sign_dev(&v.to_string(), DEV_KEY),
        &DevHashVerifier::new(DEV_KEY),
    )
}
fn default_policy() -> Policy {
    policy_with(&[]).unwrap()
}
fn gate_on(tier: &str) -> Policy {
    policy_with(&[(tier, "allow_then_detector")]).unwrap()
}
fn gate_all() -> Policy {
    policy_with(&[
        ("T1", "allow_then_detector"),
        ("T2", "allow_then_detector"),
        ("T3", "allow_then_detector"),
    ])
    .unwrap()
}
fn conv() -> Conversation {
    Conversation {
        key: b"gate-engine-test-key".to_vec(),
        tail: String::new(),
        seen: vec![],
    }
}
fn text(body: &str) -> Request {
    Request {
        destination: DEST.into(),
        body: body.as_bytes().to_vec(),
        body_is_json: false,
        attachments: vec![],
        headers: vec![],
    }
}
fn json_body(body: &str) -> Request {
    Request {
        body_is_json: true,
        ..text(body)
    }
}
fn run(req: &Request, p: &Policy, tier: Tier) -> (Action, &'static str) {
    let d = decide(req, p, tier, &conv(), &Sink::default());
    (d.action(), d.reason().as_str())
}

// ---------- the policy field ----------

#[test]
fn p0_every_existing_policy_parses_and_hashes_identically() {
    // pinned from the code before the engine field existed
    let template = default_policy().hash();
    assert_eq!(template, PIN_TEMPLATE, "template policy hash");
    let mut got = Vec::new();
    for set in &DEV_SETS {
        let p = load_policy(&policy_from_extra(&extra_of(set))).unwrap();
        got.push(p.hash());
    }
    assert_eq!(got, PIN_SETS, "dev set policy hashes");
}
const PIN_TEMPLATE: &str = "22713c1deed0980f5433b2d6f54ecafad47982f0321054325764eed20c8f17bf";
const PIN_SETS: [&str; 5] = [
    "d0dca7f83bca3d243f24b1d81777c573eaef1c2aa7a213c9fa90ae1d141e3d61",
    "209bfcaa953b2b62c16b42fd60edd2ae1d1ed8583e5d0b741791d18f7ebdf101",
    "209bfcaa953b2b62c16b42fd60edd2ae1d1ed8583e5d0b741791d18f7ebdf101",
    "209bfcaa953b2b62c16b42fd60edd2ae1d1ed8583e5d0b741791d18f7ebdf101",
    "209bfcaa953b2b62c16b42fd60edd2ae1d1ed8583e5d0b741791d18f7ebdf101",
];

#[test]
fn p1_a_tier_may_name_the_gate_engine() {
    for t in ["T1", "T2", "T3"] {
        assert!(
            policy_with(&[(t, "allow_then_detector")]).is_ok(),
            "{t}: {:?}",
            policy_with(&[(t, "allow_then_detector")]).err()
        );
    }
}

#[test]
fn p2_an_explicit_detector_engine_decides_like_no_field() {
    let p = policy_with(&[("T1", "detector"), ("T2", "detector")]).unwrap();
    assert_ne!(p.hash(), default_policy().hash(), "the field is signed");
    for body in [
        "How many claims were denied last month?",
        "please send zqxvbn now",
        "my key is AKIAIOSFODNN7EXAMPLE",
    ] {
        for tier in [Tier::T1, Tier::T2] {
            assert_eq!(
                run(&text(body), &p, tier),
                run(&text(body), &default_policy(), tier),
                "{body}"
            );
        }
    }
}

#[test]
fn p3_an_unknown_engine_value_is_an_invalid_policy() {
    for bad in ["allow", "gate", "", "Allow_Then_Detector", "detector "] {
        assert!(
            matches!(policy_with(&[("T1", bad)]), Err(PolicyError::Invalid(_))),
            "{bad:?}: {:?}",
            policy_with(&[("T1", bad)]).err()
        );
    }
    let mut v: Value = serde_json::from_str(&template_json(HOST)).unwrap();
    v["tiers"]["T1"]["engine"] = json!(1);
    let r = Policy::parse(
        &sign_dev(&v.to_string(), DEV_KEY),
        &DevHashVerifier::new(DEV_KEY),
    );
    assert!(r.is_err(), "a number is not an engine");
}

#[test]
fn p4_the_new_reason_is_on_the_closed_list() {
    assert_eq!(
        Reason::parse("not_allowlisted").map(Reason::as_str),
        Some("not_allowlisted")
    );
}

// ---------- the default engine is unchanged ----------

#[test]
fn w1_default_engine_decisions_unchanged_on_the_dev_sets() {
    let mut lines = String::new();
    let mut n = 0usize;
    for set in &DEV_SETS {
        let p = load_policy(&policy_from_extra(&extra_of(set))).unwrap();
        let mut files: Vec<_> = std::fs::read_dir(dir(set))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|f| f.ends_with(".jsonl"))
            .collect();
        files.sort();
        for f in files {
            for (i, c) in cases(set, &f).iter().enumerate() {
                let o = run_case_with(c, &p, Pipeline::V1).unwrap();
                lines.push_str(&format!("{set}|{f}|{i}|{:?}|{}\n", o.action, o.pass));
                n += 1;
            }
        }
    }
    assert_eq!(
        (n, sha256_hex(lines.as_bytes())),
        (PIN_DECISIONS_N, PIN_DECISIONS.to_string())
    );
}
const PIN_DECISIONS_N: usize = 18_220;
const PIN_DECISIONS: &str = "7f2d5eaecdc9344e14c1c13ee68874f76cf377692fe57c0df9b71cf2b79ff5ca";

// ---------- the gate tier ----------

#[test]
fn w2_gate_tier_refuses_a_word_outside_the_vocabulary_and_records_no_text() {
    let p = gate_on("T1");
    let sink = Sink::default();
    let d = decide(
        &text("please send zqxvbn now"),
        &p,
        Tier::T1,
        &conv(),
        &sink,
    );
    assert_eq!(d.action(), Action::Block);
    assert_eq!(d.reason().as_str(), "not_allowlisted");
    let recs = sink.0.borrow();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].reason, "not_allowlisted");
    assert_eq!(recs[0].decision, "deny");
    assert!(!serde_json::to_string(&recs[0]).unwrap().contains("zqxvbn"));
}

#[test]
fn w3_gate_tier_allows_plain_english() {
    let p = gate_on("T1");
    for body in [
        "How many claims were denied last month?",
        "Summarize the retention rules.",
        "hello there",
    ] {
        assert_eq!(
            run(&text(body), &p, Tier::T1),
            (Action::Allow, "clean"),
            "{body}"
        );
    }
}

#[test]
fn w4_gate_tier_blocks_secret_shapes() {
    let p = gate_all();
    let aws = ["AKIA", "IOSFODNN7", "EXAMPLE"].concat();
    let jwt = [
        "eyJhbGciOiJIUzI1NiJ9",
        ".eyJzdWIiOiIxIn0",
        ".c2lnbmF0dXJlLXZhbHVl",
    ]
    .concat();
    for body in [
        format!("my key is {aws}"),
        format!("token {jwt}"),
        ["-----BEGIN ", "PRIVATE KEY-----"].concat(),
        "card 4111 1111 1111 1111".to_string(),
        "password: hunter2".to_string(),
    ] {
        for tier in [Tier::T1, Tier::T2, Tier::T3] {
            assert_eq!(run(&text(&body), &p, tier).0, Action::Block, "{tier:?}");
        }
    }
}

#[test]
fn w5_gate_tier_digit_budget() {
    let p = gate_on("T1");
    for body in ["call 1234 then 5678 then 9", "codes 12, 34, 56, 78 and 90"] {
        assert_eq!(
            run(&text(body), &p, Tier::T1),
            (Action::Block, "not_allowlisted"),
            "{body}"
        );
    }
    assert_eq!(
        run(&text("call 1234 then 5678"), &p, Tier::T1),
        (Action::Allow, "clean"),
        "eight digits are the documented capacity"
    );
}

#[test]
fn w6_gate_tier_refuses_non_english_text_whole() {
    let p = gate_on("T1");
    for body in [
        "Wie viele Antr\u{e4}ge wurden abgelehnt?",
        "caf\u{e9} please",
    ] {
        assert_eq!(
            run(&text(body), &p, Tier::T1),
            (Action::Block, "not_allowlisted")
        );
    }
}

#[test]
fn w7_gate_tier_checks_every_string_and_key_of_a_json_body() {
    let p = gate_on("T2");
    assert_eq!(
        run(
            &json_body(r#"{"role":"user","content":"hello there"}"#),
            &p,
            Tier::T2
        ),
        (Action::Allow, "clean")
    );
    for body in [
        r#"{"role":"user","content":"hello zqxvbn"}"#,
        r#"{"role":"user","zqxvbn":"hello there"}"#,
        r#"{"messages":[{"role":"user","content":"hello"},{"role":"user","content":"x9q7"}]}"#,
    ] {
        assert_eq!(
            run(&json_body(body), &p, Tier::T2),
            (Action::Block, "not_allowlisted"),
            "{body}"
        );
    }
}

#[test]
fn w8_other_tiers_keep_their_decisions() {
    let p = gate_on("T2");
    for body in [
        "please send zqxvbn now",
        "Wie viele Antr\u{e4}ge?",
        "call 1234 then 5678 then 9",
    ] {
        for tier in [Tier::T1, Tier::T3] {
            assert_eq!(
                run(&text(body), &p, tier),
                run(&text(body), &default_policy(), tier),
                "{body} {tier:?}"
            );
        }
        assert_eq!(run(&text(body), &p, Tier::T2).0, Action::Block);
    }
}

#[test]
fn w9_a_gate_refusal_is_one_record_and_cannot_be_sent() {
    let p = gate_on("T1");
    let sink = Sink::default();
    let req = text("please send zqxvbn now");
    let d = decide(&req, &p, Tier::T1, &conv(), &sink);
    assert_eq!(sink.0.borrow().len(), 1);
    assert_eq!(sink.0.borrow()[0].label, "egress_blocked");
    let mut sent = false;
    assert_eq!(
        send_with(&d, &req.body, &mut |_| sent = true),
        Err(SendError::Blocked)
    );
    assert!(!sent);
}

#[test]
fn w10_every_fault_still_blocks_on_the_gate_tier() {
    let p = gate_on("T1");
    for f in Fault::ALL {
        let d = decide_with_fault(
            &text("hello there"),
            &p,
            Tier::T1,
            &conv(),
            &Sink::default(),
            Some(*f),
        );
        assert_eq!(d.action(), Action::Block, "{f:?}");
    }
}

#[test]
fn w11_known_limit_a_secret_of_ordinary_words_passes() {
    // pinned on purpose: the gate does not see a passphrase made of dictionary words; this test fails if that is ever claimed fixed by accident
    let p = gate_on("T1");
    assert_eq!(
        run(
            &text("the passphrase is correct horse battery staple"),
            &p,
            Tier::T1
        ),
        (Action::Allow, "clean")
    );
}

#[test]
fn w12_headers_and_the_destination_are_not_gated() {
    let p = gate_on("T1");
    let mut req = text("hello there");
    req.headers = vec![("x-trace".into(), "q7zz-local".into())];
    assert_eq!(
        run(&req, &p, Tier::T1),
        run(&req, &default_policy(), Tier::T1)
    );
}

#[test]
fn w13_gate_tier_caps_the_checked_text_at_64_kib_and_refuses_empty_text() {
    let p = gate_on("T2");
    let big = "hello there ".repeat(6000); // 72,000 bytes, under the T2 body limit
    assert_eq!(
        run(&text(&big), &p, Tier::T2),
        (Action::Block, "not_allowlisted")
    );
    assert_eq!(
        run(&text(&big), &default_policy(), Tier::T2).0,
        Action::Allow
    );
    assert_eq!(
        run(&text("   "), &p, Tier::T2),
        (Action::Block, "not_allowlisted")
    );
}

#[test]
fn w14_gate_tier_still_runs_the_detectors_on_admitted_text() {
    // admitted by the gate (eight digits, plain words) but a do-not-send term of the policy blocks it
    let mut v: Value = serde_json::from_str(&template_json(HOST)).unwrap();
    v["tiers"]["T1"]["engine"] = json!("allow_then_detector");
    v["terms"] = json!([{"words":["bluebird"],"whole_word":true,"all":true}]);
    let p = Policy::parse(
        &sign_dev(&v.to_string(), DEV_KEY),
        &DevHashVerifier::new(DEV_KEY),
    )
    .unwrap();
    assert_eq!(
        run(&text("tell them about project bluebird"), &p, Tier::T1),
        (Action::Block, "do_not_send_term")
    );
}
