//! Measure the engine setting on the DEV sets: for each set and file, the cases blocked and the cases that met their expectation, with the default
//! engine and with the word-list gate in front of the detectors on every tier; then the added time per decision on the clean files. Counts only,
//! never a case text. Run: `cargo run --release -p entropa-egress --example eg_gate_measure`.
#![allow(clippy::print_stdout, clippy::unwrap_used, clippy::expect_used)]
use entropa_egress::decide::{decide, Action, Conversation, Request};
use entropa_egress::eval::{load_policy, policy_from_extra, run_case_with, Pipeline, DEV_KEY};
use entropa_egress::policy::{sign_dev, Policy, Tier};
use entropa_egress::record::{EvidenceRequest, RecordSink};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Instant;

const SETS: [&str; 8] = [
    "eval_dev",
    "eval_dev_c",
    "eval_dev_d",
    "eval_dev_e",
    "eval_dev_f",
    "eval_dev_g",
    "eval_dev_g2",
    "eval_dev_ml",
];

struct Null;
impl RecordSink for Null {
    fn emit(&self, _: &EvidenceRequest) -> Result<(), String> {
        Ok(())
    }
}

fn dir(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(name)
}
fn policies(set: &str) -> (Policy, Policy) {
    let extra: Value = serde_json::from_str(
        &std::fs::read_to_string(dir(set).join("eg_policy_extra.json")).unwrap(),
    )
    .unwrap();
    let text = policy_from_extra(&extra);
    let mut v: Value = serde_json::from_str(&text).unwrap();
    for t in ["T1", "T2", "T3"] {
        v["tiers"][t]["engine"] = json!("allow_then_detector");
    }
    (
        load_policy(&text).unwrap(),
        load_policy(&sign_dev(&v.to_string(), DEV_KEY)).unwrap(),
    )
}
/// The gate policy of a set plus the dev registered names (eval_dev_g2/names_dev_registered.txt, registered whole, sorted as the policy requires).
fn gate_with_dev_names(set: &str) -> Policy {
    let extra: Value = serde_json::from_str(
        &std::fs::read_to_string(dir(set).join("eg_policy_extra.json")).unwrap(),
    )
    .unwrap();
    let mut v: Value = serde_json::from_str(&policy_from_extra(&extra)).unwrap();
    for t in ["T1", "T2", "T3"] {
        v["tiers"][t]["engine"] = json!("allow_then_detector");
    }
    let text =
        std::fs::read_to_string(dir("eval_dev_g2").join("names_dev_registered.txt")).unwrap();
    let mut names: Vec<&str> = text.lines().filter(|l| !l.is_empty()).collect();
    names.sort_unstable();
    v["names"] = json!(names);
    load_policy(&sign_dev(&v.to_string(), DEV_KEY)).unwrap()
}
fn cases(set: &str, file: &str) -> Vec<Value> {
    std::fs::read_to_string(dir(set).join(file))
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}
fn files(set: &str) -> Vec<String> {
    let mut f: Vec<String> = std::fs::read_dir(dir(set))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|f| f.ends_with(".jsonl"))
        .collect();
    f.sort();
    f
}

fn main() {
    let mut rows = Vec::new();
    // per family of the prose sets (eval_dev_g, eval_dev_g2): cases, blocked with the default engine, on the gate tier, and on the gate tier with
    // the dev registered names in the policy
    let mut fams: std::collections::BTreeMap<(String, String), [usize; 4]> = Default::default();
    for set in SETS {
        let (def, gate) = policies(set);
        for f in files(set) {
            let cs = cases(set, &f);
            if cs.is_empty() {
                continue;
            }
            let mut r = [(0usize, 0usize); 2];
            let named = gate_with_dev_names(set);
            for c in &cs {
                if set.starts_with("eval_dev_g") {
                    let o = run_case_with(c, &named, Pipeline::V1).unwrap();
                    fams.entry((
                        set.to_string(),
                        c["family"].as_str().unwrap_or("?").to_string(),
                    ))
                    .or_default()[3] += usize::from(o.action == Action::Block);
                }
                for (i, p) in [&def, &gate].into_iter().enumerate() {
                    let o = run_case_with(c, p, Pipeline::V1).unwrap();
                    r[i].0 += usize::from(o.action == Action::Block);
                    r[i].1 += usize::from(o.pass);
                    if set.starts_with("eval_dev_g") {
                        let e = fams
                            .entry((
                                set.to_string(),
                                c["family"].as_str().unwrap_or("?").to_string(),
                            ))
                            .or_default();
                        if i == 0 {
                            e[0] += 1;
                        }
                        e[1 + i] += usize::from(o.action == Action::Block);
                    }
                }
            }
            rows.push(json!({
                "set": set, "file": f, "cases": cs.len(),
                "default": {"blocked": r[0].0, "met_expectation": r[0].1},
                "gate": {"blocked": r[1].0, "met_expectation": r[1].1},
            }));
        }
    }
    // added time: every clean text of eval_dev_f at T1, decided many times with each engine (release build, this machine)
    let (def, gate) = policies("eval_dev_f");
    let bodies: Vec<Request> = cases("eval_dev_f", "eg_clean.jsonl")
        .iter()
        .map(|c| Request {
            destination: "https://api.model.example/v1/chat".into(),
            body: c["body"].as_str().unwrap_or("").as_bytes().to_vec(),
            body_is_json: c["body_is_json"].as_bool().unwrap_or(false),
            attachments: vec![],
            headers: vec![],
        })
        .collect();
    let conv = Conversation {
        key: b"measure".to_vec(),
        tail: String::new(),
        seen: vec![],
    };
    let per = |p: &Policy| {
        let mut t: Vec<f64> = Vec::new();
        for _ in 0..20 {
            for b in &bodies {
                let s = Instant::now();
                let _ = decide(b, p, Tier::T1, &conv, &Null);
                t.push(s.elapsed().as_secs_f64() * 1e6);
            }
        }
        t.sort_by(|a, b| a.total_cmp(b));
        let q = |x: f64| t[((t.len() - 1) as f64 * x) as usize];
        json!({"p50_us": q(0.5).round(), "p99_us": q(0.99).round(), "n": t.len()})
    };
    // the base word list is loaded once, before timing
    let _ = decide(&bodies[0], &gate, Tier::T1, &conv, &Null);
    let lat = json!({"default": per(&def), "gate": per(&gate)});
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({"rows": rows, "families": fams.iter().map(|((s, f), v)| json!({"set": s, "family": f, "cases": v[0], "default_blocked": v[1], "gate_blocked": v[2], "gate_with_dev_names_blocked": v[3]})).collect::<Vec<_>>(), "latency_t1_clean_f": lat})).unwrap()
    );
}
