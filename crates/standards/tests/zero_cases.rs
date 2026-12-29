//! A bar over no cases is not passed: a set with nothing in it has measured nothing.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_standards::r2eval::{self, HeldOut};
use entropa_standards::retrieve::Retriever;
use entropa_standards::{eval, r3eval, rs1eval};
use serde_json::Value;

fn empty() -> HeldOut {
    HeldOut {
        desc: vec![],
        idn: vec![],
        ooc: vec![],
        inj: vec![],
        stale: vec![],
    }
}
/// The names of the bars that are called passed.
fn passed(rep: &Value) -> Vec<String> {
    let bars = rep["bars"].as_object().unwrap();
    assert!(bars.len() >= 4, "{bars:?}");
    bars.iter()
        .filter(|(_, b)| b["passed"] == true)
        .map(|(k, _)| k.clone())
        .collect()
}

#[test]
fn z1_the_corpus_results_bars() {
    let got: Vec<String> = eval::bars(0, 0, 0, 0, 0, 0, 0, 0)
        .into_iter()
        .filter(|b| b.passed)
        .map(|b| b.name)
        .collect();
    assert!(got.is_empty(), "passed over no cases: {got:?}");
    // with cases nothing changes
    let full = eval::bars(60, 60, 20, 20, 0, 10, 10, 10);
    assert!(full.iter().all(|b| b.passed));
}

#[test]
fn z2_the_r3_bars() {
    let r = Retriever::from_clauses("v", &"a".repeat(64), vec![]);
    let (off, on) = r2eval::configs();
    let rep = r3eval::run_heldout_r3_with(&r, "v", &empty(), &off, &on);
    assert_eq!(passed(&rep), Vec::<String>::new());
}

#[test]
fn z3_the_rs1_bars() {
    let r = Retriever::from_clauses("v", &"a".repeat(64), vec![]);
    let (off, on) = r2eval::configs();
    let rep = rs1eval::run_heldout_rs1_set(&r, "v", &empty(), &[], &[], (&off, &on), "");
    assert_eq!(passed(&rep), Vec::<String>::new());
}
