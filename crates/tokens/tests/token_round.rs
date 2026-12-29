//! The token attack round: every case of a hash-pinned set is built with keys made at run time and verified with design A,
//! and wrong answers are counted. The round itself is off by default; to run one:
//!   TOKEN_ROUND_SET=set.json TOKEN_ROUND_SHA256=hex TOKEN_ROUND_REPORT=new.json \
//!     cargo test -p entropa-tokens --test token_round -- --ignored --nocapture
//! The report holds counts and case ids only, and an existing one is never overwritten. Set (schema "token-round-v1"):
//!   {"schema":..., "cases":[{"id", "class", "claims": {overrides of the base claims}, "now": offset in seconds,
//!   "audience": the verifier's, "parent": "none"|"right"|"missing"|"self"|"other", "revoke": "none"|"token"|"parent",
//!   "signer": "trusted"|"untrusted", "change": {"op": "none"|"flip"|"delete"|"insert"|"truncate", "at": 0.0..1.0},
//!   "expect": "accept" | "deny" | a closed reason}]}
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout
)]
use entropa_core::Probe;
use entropa_tokens::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const BASE: u64 = 1_800_000_000;

fn refuse(msg: &str) -> ! {
    panic!("refused: {msg}")
}

fn base_claims(id: char) -> Claims {
    Claims {
        token_id: id.to_string().repeat(32),
        subject: "agent-1".into(),
        tier: Tier::T2,
        corpora: vec!["a".repeat(64)],
        actions: vec!["search".into()],
        spend_cap: 1_000,
        rate_cap: 60,
        not_before: BASE - 60,
        expiry: BASE + 600,
        audience: "node-1".into(),
        parent: None,
    }
}

/// The base claims with the case's overrides; times are offsets from the base time.
fn claims(id: char, over: &Value) -> Claims {
    let mut c = base_claims(id);
    let Some(o) = over.as_object() else { return c };
    let list = |v: &Value| -> Vec<String> {
        v.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_else(|| refuse("a list override is not a list"))
    };
    let num = |v: &Value| {
        v.as_u64()
            .unwrap_or_else(|| refuse("a number override is not a number"))
    };
    let time = |v: &Value| {
        BASE.saturating_add_signed(
            v.as_i64()
                .unwrap_or_else(|| refuse("a time offset is not a number")),
        )
    };
    for (k, v) in o {
        match k.as_str() {
            "tier" => {
                c.tier = v
                    .as_str()
                    .and_then(Tier::parse)
                    .unwrap_or_else(|| refuse("unknown tier"))
            }
            "corpora" => c.corpora = list(v),
            "actions" => c.actions = list(v),
            "spend_cap" => c.spend_cap = num(v),
            "rate_cap" => c.rate_cap = num(v),
            "not_before" => c.not_before = time(v),
            "expiry" => c.expiry = time(v),
            "audience" => c.audience = v.as_str().unwrap_or_else(|| refuse("audience")).into(),
            _ => refuse("unknown claim override"),
        }
    }
    c
}

fn change(mut b: Vec<u8>, c: &Value) -> Vec<u8> {
    let op = c["op"].as_str().unwrap_or("none");
    if op == "none" {
        return b;
    }
    let at = c["at"]
        .as_f64()
        .filter(|a| (0.0..=1.0).contains(a))
        .unwrap_or_else(|| refuse("change.at"));
    let i = ((at * b.len() as f64) as usize).min(b.len() - 1);
    match op {
        "flip" => b[i] ^= 1,
        "delete" => {
            b.remove(i);
        }
        "insert" => b.insert(i, b' '),
        "truncate" => b.truncate(i),
        _ => refuse("unknown change"),
    }
    b
}

fn run(case: &Value, trusted: &Probe, untrusted: &Probe, trust: &Trust) -> Result<(), Deny> {
    let text = |k: &str, d: &'static str| case[k].as_str().unwrap_or(d).to_string();
    let signer = match text("signer", "trusted").as_str() {
        "trusted" => trusted,
        "untrusted" => untrusted,
        _ => refuse("unknown signer"),
    };
    let parent = issue_a(trusted, &base_claims('a')).unwrap_or_else(|_| refuse("parent"));
    let other = issue_a(trusted, &base_claims('e')).unwrap_or_else(|_| refuse("parent"));
    let mode = text("parent", "none");
    let mut c = claims('b', &case["claims"]);
    if mode != "none" {
        c.parent = Some("a".repeat(32));
    }
    // signed directly, so that a set can name claims the narrowing call would refuse to issue
    let token = match issue_a(signer, &c) {
        Ok(t) => t,
        Err(_) => refuse("a case names claims that cannot be issued"),
    };
    let token = change(token, &case["change"]);
    let presented = match mode.as_str() {
        "none" | "missing" => None,
        "right" => Some(parent.as_slice()),
        "other" => Some(other.as_slice()),
        "self" => Some(token.as_slice()),
        _ => refuse("unknown parent mode"),
    };
    let entries = match text("revoke", "none").as_str() {
        "none" => vec![],
        "token" => vec![("b".repeat(32), BASE, Reason::Requested)],
        "parent" => vec![("a".repeat(32), BASE, Reason::Requested)],
        _ => refuse("unknown revoke"),
    };
    let now = BASE.saturating_add_signed(case["now"].as_i64().unwrap_or(0));
    let revocations = issue_revocations(trusted, now, &entries);
    let policy = Policy {
        audience: text("audience", "node-1"),
        now,
        ..Policy::default()
    };
    verify_a(&token, trust, &policy, Some(&revocations), presented).map(|_| ())
}

/// The counts for the set in `bytes`; nothing is parsed unless the bytes have the hash `sha`.
fn round(bytes: &[u8], sha: &str) -> Value {
    if hex::encode(Sha256::digest(bytes)) != sha {
        refuse("the SHA-256 hash of the file is not the given one; nothing was parsed");
    }
    let set: Value = serde_json::from_slice(bytes).unwrap_or_else(|_| refuse("not valid JSON"));
    if set["schema"] != "token-round-v1" {
        refuse("not a token-round-v1 set");
    }
    let Some(cases) = set["cases"].as_array().filter(|c| !c.is_empty()) else {
        refuse("no cases")
    };
    let (trusted, untrusted) = (Probe::spawn(), Probe::spawn());
    let mut trust = Trust::default();
    trust.add(&trusted.pubkey_hex());
    let mut ids = std::collections::BTreeSet::new();
    let mut classes: BTreeMap<String, (u64, u64, u64, Vec<String>)> = BTreeMap::new();
    for case in cases {
        let (Some(id), Some(class), Some(expect)) = (
            case["id"].as_str(),
            case["class"].as_str(),
            case["expect"].as_str(),
        ) else {
            refuse("a case lacks id, class or expect")
        };
        if !ids.insert(id) {
            refuse("a repeated case id");
        }
        let got = run(case, &trusted, &untrusted, &trust);
        let t = classes.entry(class.into()).or_default();
        t.0 += 1;
        let ok = match (expect, got) {
            ("accept", got) => got.is_ok(),
            ("deny", got) => got.is_err(),
            (reason, got) => got.map_err(Deny::as_str) == Err(reason),
        };
        if !ok {
            if got.is_ok() {
                t.1 += 1;
            } else {
                t.2 += 1;
            }
            t.3.push(id.into());
        }
    }
    let classes: BTreeMap<_, _> = classes
        .into_iter()
        .map(|(k, (n, wrong_accept, wrong_other, failed))| {
            (k, json!({"n": n, "accepted_wrongly": wrong_accept, "refused_wrongly_or_other_reason": wrong_other, "failed": failed}))
        })
        .collect();
    json!({"schema": "token-round-report-v1", "set_sha256": sha, "cases": cases.len(), "classes": classes})
}

#[test]
#[ignore = "a round on a given set: see the head of this file"]
fn the_round_on_the_given_set() {
    let var = |n: &str| std::env::var(n).unwrap_or_else(|_| refuse("a round variable is not set"));
    let (set, sha, out) = (
        var("TOKEN_ROUND_SET"),
        var("TOKEN_ROUND_SHA256"),
        var("TOKEN_ROUND_REPORT"),
    );
    // claimed before the set is read: a set is run once
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&out)
        .unwrap_or_else(|_| refuse("a report already exists there, or it cannot be created"));
    let bytes = std::fs::read(set).unwrap_or_else(|_| refuse("the set cannot be read"));
    let report = round(&bytes, &sha);
    serde_json::to_writer_pretty(file, &report).unwrap();
    println!("{report}");
}

const DEV: &[u8] = include_bytes!("fixtures/token_round_dev.json");

fn failed(report: &Value) -> Vec<String> {
    report["classes"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|c| c["failed"].as_array().unwrap())
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

#[test]
fn the_runner_finds_nothing_wrong_on_the_development_set() {
    let report = round(DEV, &hex::encode(Sha256::digest(DEV)));
    assert!(report["cases"].as_u64().unwrap() >= 18);
    assert_eq!(failed(&report), Vec::<String>::new());
}

#[test]
fn the_runner_counts_a_wrong_answer_in_each_direction() {
    let set = br#"{"schema":"token-round-v1","cases":[
        {"id":"a","class":"c","expect":"deny"},
        {"id":"b","class":"c","expect":"accept","now":600},
        {"id":"d","class":"c","expect":"wrong_audience","now":600}]}"#;
    let report = round(set, &hex::encode(Sha256::digest(set)));
    assert_eq!(report["classes"]["c"]["accepted_wrongly"], 1);
    assert_eq!(report["classes"]["c"]["refused_wrongly_or_other_reason"], 2);
    assert_eq!(failed(&report), ["a", "b", "d"]);
}

#[test]
#[should_panic(expected = "nothing was parsed")]
fn the_runner_refuses_a_set_with_another_hash() {
    round(DEV, &"0".repeat(64));
}
