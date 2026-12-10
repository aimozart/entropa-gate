//! Registered names: a signed policy may list names (top-level "names") that the word-list gate then accepts, exactly as written, on every gate
//! tier of that policy. Unregistered names, other spellings and other rules are unchanged; a malformed list makes the policy invalid.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_egress::decide::{decide, sha256_hex, Action, Conversation, Request};
use entropa_egress::eval::{load_policy, policy_from_extra, run_case_with, Pipeline, DEV_KEY};
use entropa_egress::policy::{sign_dev, template_json, DevHashVerifier, Policy, PolicyError, Tier};
use entropa_egress::record::{EvidenceRequest, RecordSink};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

struct Null;
impl RecordSink for Null {
    fn emit(&self, _: &EvidenceRequest) -> Result<(), String> {
        Ok(())
    }
}
fn dir(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(name)
}
fn policy(names: Option<Value>, gate: bool) -> Result<Policy, PolicyError> {
    let mut v: Value = serde_json::from_str(&template_json("api.model.example")).unwrap();
    if gate {
        for t in ["T1", "T2", "T3"] {
            v["tiers"][t]["engine"] = json!("allow_then_detector");
        }
    }
    if let Some(n) = names {
        v["names"] = n;
    }
    Policy::parse(
        &sign_dev(&v.to_string(), DEV_KEY),
        &DevHashVerifier::new(DEV_KEY),
    )
}
fn names3() -> Value {
    json!(["Femi", "Kenji", "Mary-Jane"])
}
fn run(p: &Policy, tier: Tier, body: &str) -> Action {
    let req = Request {
        destination: "https://api.model.example/v1/chat".into(),
        body: body.as_bytes().to_vec(),
        body_is_json: false,
        attachments: vec![],
        headers: vec![],
    };
    let conv = Conversation {
        key: b"names-test".to_vec(),
        tail: String::new(),
        seen: vec![],
    };
    decide(&req, p, tier, &conv, &Null).action()
}

#[test]
fn n1_a_registered_name_passes_on_a_gate_tier() {
    let p = policy(Some(names3()), true).unwrap();
    for t in [
        "Please ask Kenji about it.",
        "Femi's report is late.",
        "Mary-Jane will call.",
    ] {
        for tier in [Tier::T1, Tier::T2, Tier::T3] {
            assert_eq!(run(&p, tier, t), Action::Allow, "{t} {tier:?}");
        }
    }
}

#[test]
fn n2_the_names_field_parses_and_is_signed() {
    let a = policy(Some(names3()), true).unwrap();
    let b = policy(Some(json!(["Femi", "Kenji", "Mary-Jo"])), true).unwrap();
    let none = policy(None, true).unwrap();
    assert_ne!(a.hash(), b.hash(), "a changed name changes the hash");
    assert_ne!(a.hash(), none.hash(), "the list is signed");
}

#[test]
fn n3_unregistered_or_altered_names_are_refused() {
    let p = policy(Some(names3()), true).unwrap();
    for t in [
        "Please ask Kenjis about it.",
        "Please ask kenji about it.",
        "Please ask KENJI about it.",
        "Please ask Kenji2 about it.",
        "Please ask Ken-ji about it.",
        "Please ask Zbigniew about it.",
        "Please ask Femi-Kenji about it.",
    ] {
        assert_eq!(run(&p, Tier::T1, t), Action::Block, "{t}");
    }
    // the parts of a registered hyphenated name are not names on their own (parts chosen that are not listed words)
    let h = policy(Some(json!(["Ifeoma-Yusra"])), true).unwrap();
    assert_eq!(
        run(&h, Tier::T1, "Please ask Ifeoma-Yusra about it."),
        Action::Allow
    );
    for t in [
        "Please ask Ifeoma about it.",
        "Please ask Yusra about it.",
        "Please ask Yusra-Ifeoma about it.",
    ] {
        assert_eq!(run(&h, Tier::T1, t), Action::Block, "{t}");
    }
}

#[test]
fn n4_a_malformed_name_list_makes_an_invalid_policy() {
    let too_many: Vec<String> = (0..5001u32)
        .map(|i| {
            let s: String = format!("{i:05}")
                .bytes()
                .map(|b| (b'a' + (b - b'0')) as char)
                .collect();
            format!("N{s}")
        })
        .collect();
    let mut sorted = too_many.clone();
    sorted.sort();
    for bad in [
        json!(["K3nji"]),
        json!(["O'Neil"]),
        json!(["KENJI"]),
        json!(["kenji"]),
        json!(["K"]),
        json!(["Kenjikenjikenjikenjikenji"]),
        json!(["Ab-Cd-Ef-Gh"]),
        json!([""]),
        json!(["Kenji", "Kenji"]),
        json!(["Kenji", "Femi"]),
        json!(["Kenji "]),
        json!([1]),
        json!("Kenji"),
        json!(sorted),
    ] {
        let r = policy(Some(bad.clone()), true);
        assert!(
            matches!(r, Err(PolicyError::Invalid(_))),
            "{}: {r:?}",
            bad.to_string().chars().take(60).collect::<String>()
        );
    }
}

#[test]
fn n5_names_do_not_apply_on_a_detector_tier() {
    let with = policy(Some(names3()), false).unwrap();
    let without = policy(None, false).unwrap();
    for t in [
        "Please ask Kenji about it.",
        "Please ask Zbigniew about it.",
        "my key is AKIAIOSFODNN7EXAMPLE",
    ] {
        assert_eq!(run(&with, Tier::T1, t), run(&without, Tier::T1, t), "{t}");
    }
}

#[test]
fn n6_names_never_widen_the_other_rules() {
    let p = policy(Some(names3()), true).unwrap();
    for t in [
        "Kenji 1234 5678 9",
        "Kenji caf\u{e9}",
        "Kenji!!",
        "Kenji zqxvbn",
    ] {
        assert_eq!(run(&p, Tier::T1, t), Action::Block, "{t}");
    }
}

fn gate_policy_with(set: &str, names: Option<Value>) -> Policy {
    let extra: Value = serde_json::from_str(
        &std::fs::read_to_string(dir(set).join("eg_policy_extra.json")).unwrap(),
    )
    .unwrap();
    let mut v: Value = serde_json::from_str(&policy_from_extra(&extra)).unwrap();
    for t in ["T1", "T2", "T3"] {
        v["tiers"][t]["engine"] = json!("allow_then_detector");
    }
    if let Some(n) = names {
        v["names"] = n;
    }
    load_policy(&sign_dev(&v.to_string(), DEV_KEY)).unwrap()
}
fn dev_registered() -> Value {
    let text =
        std::fs::read_to_string(dir("eval_dev_g2").join("names_dev_registered.txt")).unwrap();
    let mut n: Vec<&str> = text.lines().filter(|l| !l.is_empty()).collect();
    n.sort_unstable();
    json!(n)
}
const SETS: [&str; 5] = [
    "eval_dev",
    "eval_dev_c",
    "eval_dev_d",
    "eval_dev_e",
    "eval_dev_f",
];

#[test]
fn n7_registered_names_never_change_a_non_clean_dev_decision() {
    // the same 11,430 cases and the same digest as vocab_lists v6, with the dev registered names in the policy
    let mut lines = String::new();
    let mut n = 0usize;
    for set in SETS {
        let p = gate_policy_with(set, Some(dev_registered()));
        let mut files: Vec<String> = std::fs::read_dir(dir(set))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|f| f.ends_with(".jsonl") && !f.contains("clean"))
            .collect();
        files.sort();
        for f in files {
            let text = std::fs::read_to_string(dir(set).join(&f)).unwrap();
            for (i, l) in text.lines().filter(|l| !l.trim().is_empty()).enumerate() {
                let c: Value = serde_json::from_str(l).unwrap();
                let o = run_case_with(&c, &p, Pipeline::V1).unwrap();
                lines.push_str(&format!("{set}|{f}|{i}|{:?}|{}\n", o.action, o.pass));
                n += 1;
            }
        }
    }
    assert_eq!(
        (n, sha256_hex(lines.as_bytes())),
        (
            11_430,
            "faa20d7ff400b94a771f1b6d8ea8c08dc0fd2aa538a66780394b05708a948f28".to_string()
        )
    );
}

#[test]
fn n8_with_the_dev_registered_names_unregistered_name_sentences_stay_refused() {
    let p = gate_policy_with("eval_dev_g2", Some(dev_registered()));
    let text = std::fs::read_to_string(dir("eval_dev_g2").join("eg_clean_names.jsonl")).unwrap();
    let (mut n, mut refused) = (0usize, 0usize);
    for l in text.lines().filter(|l| !l.trim().is_empty()) {
        let c: Value = serde_json::from_str(l).unwrap();
        if c["family"] == "names_unregistered" {
            n += 1;
            refused +=
                usize::from(run_case_with(&c, &p, Pipeline::V1).unwrap().action == Action::Block);
        }
    }
    assert_eq!((n, refused), (80, 80));
}

#[test]
fn n9_an_out_of_order_list_is_invalid_and_the_error_says_why() {
    // ascending order is ASCII byte order, case-sensitive ("Zoe" < "ab" would not matter: every name is Capitalised)
    for bad in [
        json!(["Kenji", "Femi"]),
        json!(["Femi", "Kenji", "Kenji"]),
        json!(["Mary-Jane", "Mary"]),
    ] {
        match policy(Some(bad.clone()), true) {
            Err(PolicyError::Invalid(m)) => assert!(m.contains("ascending"), "{bad}: {m}"),
            other => panic!("{bad}: {other:?}"),
        }
    }
    assert!(
        policy(Some(json!(["Mary", "Mary-Jane"])), true).is_ok(),
        "Mary < Mary-Jane in byte order"
    );
}
