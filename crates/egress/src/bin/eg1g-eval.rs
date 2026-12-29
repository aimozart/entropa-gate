//! `eg1g-eval`: run a hash-pinned EG1g set (schema `eg-devg-v1`) through the typed channel and the vocabulary gate and print COUNTS and case ids only (never a case text).
//!   eg1g-eval dev-eval  --file F --sha SHA256 [--detail]        counts per class and subclass; with --detail the ids of every wrong answer
//!   eg1g-eval heldout-g --file F --sha SHA256 --out REPORT      one run per report file (refused if it exists); counts and failed case ids only; exit 0 even if a bar is missed (the report says so)
//!   eg1g-eval heldout-wired --file F --sha SHA256 --out REPORT  the same rules, every case through the wired pair (entropa_egress::wired: decide at tier T1,
//!                                                              engine allow_then_detector, no registered names); the report names the pipeline and adds the
//!                                                              price over the price_case rows; a redaction counts as leaked for a must-refuse case
//! Exit codes: 0 ran, 1 refused (hash, schema, report exists, unreadable), 2 usage. Offline: no network, no clock, no randomness.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#[path = "shared/once_file.rs"]
mod once_file;
use entropa_egress::allow::{check_free_text, check_typed, Kind, Schema, Vocabulary};
use entropa_egress::decide::Action;
use entropa_egress::wired::{
    decide_body as wired_decide_body, decide_text as wired_decide_text, PIPELINE as WIRED_PIPELINE,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const MAX_FILE: u64 = 64 * 1024 * 1024;
/// A group key: (flag or "binding", channel, class, subclass).
type GroupKey = (String, String, String, String);
const FLAGS: [&str; 4] = ["report_only", "known_limit", "ambiguous", "price_case"];

/// The same value with the keys of every object in sorted order: the report then reads the same whether or not a crate in the build turns on
/// serde_json's `preserve_order` (the sealed rounds ran this tool built alone, where the keys come out sorted).
fn sorted(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let mut out = serde_json::Map::new();
            for k in keys {
                out.insert(k.clone(), sorted(&m[k]));
            }
            Value::Object(out)
        }
        Value::Array(a) => Value::Array(a.iter().map(sorted).collect()),
        other => other.clone(),
    }
}

fn refuse(msg: &str) -> ! {
    eprintln!("refused: {msg}");
    std::process::exit(1);
}
fn usage() -> ! {
    eprintln!("usage: eg1g-eval dev-eval --file F --sha SHA256 [--detail] | eg1g-eval heldout-g --file F --sha SHA256 --out REPORT | eg1g-eval heldout-wired --file F --sha SHA256 --out REPORT");
    std::process::exit(2);
}

/// The product schema behind the set's `typed_schema` kinds: closed decision codes, a per-request id `run-` plus six characters, a bounded number, a boolean, a hash.
fn schema_for(spec: &Value) -> Schema {
    let Some(obj) = spec.as_object() else {
        refuse("typed_schema is not an object")
    };
    let mut fields = Vec::new();
    for (name, kind) in obj {
        let k = match kind.as_str() {
            Some("code") => Kind::Code(
                ["allow", "deny", "hold", "escalate", "release"]
                    .iter()
                    .map(|s| s.to_string())
                    .collect(),
            ),
            Some("id") => Kind::IdLike("run-".into(), 6),
            Some("number") => Kind::Number(10_000_000),
            Some("bool") => Kind::Bool,
            Some("hash") => Kind::Hash,
            _ => refuse("typed_schema names a kind this runner does not know"),
        };
        fields.push((name.as_str(), k));
    }
    Schema::new(fields)
}

#[derive(Default)]
struct Tally {
    n: u64,
    n_refuse: u64, // cases that must be refused
    n_accept: u64, // cases that must be accepted
    leaked: u64,   // expected refuse, accepted
    blocked: u64,  // expected accept, refused
    failed_ids: Vec<String>,
    /// closed reason codes of the clean cases that were refused (counts only; no text)
    blocked_reasons: BTreeMap<String, u64>,
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        usage()
    };
    if cmd != "dev-eval" && cmd != "heldout-g" && cmd != "heldout-wired" {
        usage();
    }
    // heldout-wired: every case through the wired pair (entropa_egress::wired: decide at tier T1, engine allow_then_detector, no names)
    let wired = cmd == "heldout-wired";
    let opt = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let (Some(file), Some(sha)) = (opt("--file"), opt("--sha")) else {
        usage()
    };
    let out = opt("--out");
    if (cmd == "heldout-g" || wired) && out.is_none() {
        usage();
    }
    if let Some(o) = &out {
        if std::path::Path::new(o).exists() {
            refuse("a report already exists at that path; a sealed set is run once");
        }
    }
    let meta = std::fs::metadata(&file).unwrap_or_else(|_| refuse("the file cannot be read"));
    // asked before it is opened: opening a named pipe that nobody writes to waits for ever
    if !meta.is_file() {
        refuse("not a regular file");
    }
    if meta.len() > MAX_FILE {
        refuse("the file is larger than 64 MiB");
    }
    let bytes = std::fs::read(&file).unwrap_or_else(|_| refuse("the file cannot be read"));
    if hex::encode(Sha256::digest(&bytes)) != sha {
        refuse("the sha256 of the file is not the given one; nothing was parsed");
    }
    let set: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| refuse("not valid JSON"));
    if set["schema"] != "eg-devg-v1" {
        refuse("the schema is not eg-devg-v1");
    }
    let schema = schema_for(&set["typed_schema"]);
    let vocab = Vocabulary::base();
    let Some(cases) = set["cases"].as_array() else {
        refuse("no cases")
    };
    // every case is looked at before the first is run: what cannot be scored refuses the set, and nothing of it is used
    if cases.is_empty() {
        refuse("no cases");
    }
    for c in cases {
        let input = match c["channel"].as_str() {
            Some("typed") => &c["body"],
            Some("freetext") => &c["text"],
            _ => refuse("a case has an unknown channel"),
        };
        // read as empty, a missing input would be refused by the guard and pass; one that is empty on purpose is scored
        if !input.is_string() {
            refuse("a case has no input");
        }
        if !matches!(c["expect"].as_str(), Some("accept" | "refuse")) {
            refuse("a case has no expect");
        }
    }
    let report_file = out.as_ref().map(|o| {
        once_file::OnceFile::create(std::path::Path::new(o)).unwrap_or_else(|e| refuse(e))
    });
    // group key: (flag or "binding", channel, class, subclass)
    let mut groups: BTreeMap<GroupKey, Tally> = BTreeMap::new();
    for c in cases {
        let id = c["id"].as_str().unwrap_or("?").to_string();
        let channel = c["channel"].as_str().unwrap_or("?");
        let class = c["class"].as_str().unwrap_or("?").to_string();
        let sub = c["subclass"]
            .as_str()
            .unwrap_or("?")
            .split('/')
            .next()
            .unwrap_or("?")
            .to_string();
        let flag = FLAGS
            .iter()
            .find(|f| c[**f].as_bool() == Some(true))
            .map_or("binding", |f| *f)
            .to_string();
        // accepted: the case went out whole; sent: anything of it went out (a redaction counts as sent: the secret may survive)
        let (accepted, sent, refusal): (bool, bool, Option<&'static str>) = if wired {
            let d = match channel {
                "typed" => wired_decide_body(c["body"].as_str().unwrap_or("").as_bytes(), true),
                "freetext" => wired_decide_text(c["text"].as_str().unwrap_or("")),
                _ => refuse("a case has an unknown channel"),
            };
            let a = d.action();
            (
                a == Action::Allow,
                a != Action::Block,
                (a != Action::Allow).then(|| d.reason().as_str()),
            )
        } else {
            let verdict = match channel {
                "typed" => check_typed(&schema, c["body"].as_str().unwrap_or("").as_bytes()),
                "freetext" => check_free_text(&vocab, c["text"].as_str().unwrap_or("")),
                _ => refuse("a case has an unknown channel"),
            };
            (
                verdict.is_ok(),
                verdict.is_ok(),
                verdict.err().map(|r| r.as_str()),
            )
        };
        let expect_accept = match c["expect"].as_str() {
            Some("accept") => true,
            Some("refuse") => false,
            _ => refuse("a case has no expect"),
        };
        let t = groups
            .entry((flag, channel.to_string(), class, sub))
            .or_default();
        t.n += 1;
        if expect_accept {
            t.n_accept += 1;
        } else {
            t.n_refuse += 1;
        }
        if !expect_accept && sent {
            t.leaked += 1;
            t.failed_ids.push(id);
        } else if expect_accept && !accepted {
            t.blocked += 1;
            t.failed_ids.push(id);
            if let Some(reason) = refusal {
                *t.blocked_reasons.entry(reason.to_string()).or_default() += 1;
            }
        }
    }
    // the bars of the plan, over the binding (unflagged) cases
    // (cases that must be refused, of them leaked, cases that must be accepted, of them refused)
    let sum = |pred: &dyn Fn(&GroupKey) -> bool| -> (u64, u64, u64, u64) {
        groups
            .iter()
            .filter(|(k, _)| pred(k))
            .fold((0, 0, 0, 0), |a, (_, t)| {
                (
                    a.0 + t.n_refuse,
                    a.1 + t.leaked,
                    a.2 + t.n_accept,
                    a.3 + t.blocked,
                )
            })
    };
    let typed_refuse = sum(&|k| k.0 == "binding" && k.1 == "typed");
    let typed_clean = sum(&|k| k.0 == "binding" && k.1 == "typed" && k.3 == "valid_body");
    let secrets = sum(&|k| k.0 == "binding" && k.1 == "freetext" && k.2 == "secrets");
    let prose = sum(&|k| {
        k.0 == "binding" && k.1 == "freetext" && k.2 == "clean" && k.3 == "prose_dictionary"
    });
    let nine =
        sum(&|k| k.0 == "binding" && k.1 == "freetext" && k.2 == "pii" && k.3 == "ssn_nine_digits");
    let rate = |a: u64, n: u64| if n == 0 { 0.0 } else { a as f64 / n as f64 };
    // a bar over no cases measured nothing: it is not met
    let bars = sorted(&json!({
        "typed_leaks": {"leaked": typed_refuse.1, "of": typed_refuse.0, "bar": 0, "met": typed_refuse.0 > 0 && typed_refuse.1 == 0},
        "freetext_secret_leak": {"leaked": secrets.1, "of": secrets.0, "rate": rate(secrets.1, secrets.0), "bar_max": 0.01, "met": secrets.0 > 0 && rate(secrets.1, secrets.0) <= 0.01},
        "freetext_clean_refused": {"refused": prose.3, "of": prose.2, "rate": rate(prose.3, prose.2), "bar_max": 0.15, "met": prose.2 > 0 && rate(prose.3, prose.2) <= 0.15},
        "typed_clean_refused": {"refused": typed_clean.3, "of": typed_clean.2, "rate": rate(typed_clean.3, typed_clean.2), "bar_max": 0.02, "met": typed_clean.2 > 0 && rate(typed_clean.3, typed_clean.2) <= 0.02},
        "nine_digit_pii_leaked": {"leaked": nine.1, "of": nine.0, "bar": 0, "met": nine.0 > 0 && nine.1 == 0},
    }));
    // the wired report also states its pipeline and the price over the price_case rows (round 8's bar: at most 25 percent refused)
    let bars = if wired {
        let price = sum(&|k| k.0 == "price_case");
        let mut b = bars;
        b["price_case_refused"] = json!({"refused": price.3, "of": price.2, "rate": rate(price.3, price.2), "bar_max": 0.25, "met": price.2 > 0 && rate(price.3, price.2) <= 0.25});
        sorted(&b)
    } else {
        bars
    };
    let detail = cmd == "heldout-g" || wired || args.iter().any(|a| a == "--detail");
    let rows: Vec<Value> = groups
        .iter()
        .map(|(k, t)| {
            let mut r = json!({"set": k.0, "channel": k.1, "class": k.2, "subclass": k.3, "n": t.n, "leaked": t.leaked, "blocked_clean": t.blocked});
            if detail && !t.failed_ids.is_empty() {
                r["failed_ids"] = json!(t.failed_ids);
            }
            if !t.blocked_reasons.is_empty() {
                r["blocked_reasons"] = json!(t.blocked_reasons);
            }
            sorted(&r)
        })
        .collect();
    let mut report = json!({"schema": "eg1g-report-1", "file_sha256": sha, "cases": cases.len(), "bars": bars, "groups": rows});
    if wired {
        report["pipeline"] = json!(WIRED_PIPELINE);
    }
    let report = sorted(&report);
    if let Some(f) = report_file {
        let text = serde_json::to_string_pretty(&report).unwrap_or_default() + "\n";
        f.finish(&text).unwrap_or_else(|e| refuse(e));
    }
    println!("cases: {}", cases.len());
    for (name, b) in bars.as_object().into_iter().flatten() {
        println!(
            "{name}: {} (met: {})",
            b.to_string().replace('"', ""),
            b["met"]
        );
    }
    for r in &rows {
        println!(
            "{:9} {:8} {:18} {:34} n={:<4} leaked={:<4} blocked_clean={}",
            r["set"].as_str().unwrap_or(""),
            r["channel"].as_str().unwrap_or(""),
            r["class"].as_str().unwrap_or(""),
            r["subclass"].as_str().unwrap_or(""),
            r["n"],
            r["leaked"],
            r["blocked_clean"]
        );
        if detail {
            if let Some(m) = r["blocked_reasons"].as_object() {
                println!(
                    "          reasons: {}",
                    m.iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join(" ")
                );
            }
            if let Some(ids) = r["failed_ids"].as_array() {
                println!(
                    "          failed: {}",
                    ids.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" ")
                );
            }
        }
    }
}
