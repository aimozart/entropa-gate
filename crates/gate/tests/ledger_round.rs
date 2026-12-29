//! The ledger tamper round: each case of a hash-pinned set changes a fresh copy of a synthetic ledger, and what the
//! verifier accepts is counted. The round itself is off by default; to run one:
//!   LEDGER_ROUND_SET=set.json LEDGER_ROUND_SHA256=hex LEDGER_ROUND_REPORT=new.json \
//!     cargo test -p entropa-gate --test ledger_round -- --ignored --nocapture
//! The report holds counts and case ids only, and an existing one is never overwritten. Set (schema "ledger-tamper-v1"):
//!   {"schema":..., "records": 1..50, "cases": [{"id", "class", "target": "records"|"checkpoints"|"anchor",
//!   "op": "flip"|"delete"|"insert"|"truncate"|"drop_line"|"dup_line"|"swap_lines"|"none", "at": 0.0..1.0,
//!   "byte": 0..255 (insert), "expect": "refuse"|"accept"}]}
//! "at" picks the byte, or for line operations the line, as a fraction of the file. A case counts as accepted when
//! `check --anchor` on the changed copy succeeds; the anchor is a signed one taken before the change.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout
)]
#[cfg(unix)]
use serde_json::{json, Value};
#[cfg(unix)]
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::collections::BTreeMap;
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::process::{Command, Stdio};

#[cfg(unix)]
fn gate(args: &[&str], stdin: &[u8]) -> bool {
    let mut child = Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // a command that reads nothing may be gone before the write
    let _ = child.stdin.take().unwrap().write_all(stdin);
    child.wait().unwrap().success()
}

#[cfg(unix)]
/// A copy of the node directory, directory modes included.
fn copy(from: &Path, to: &Path) {
    std::fs::create_dir(to).unwrap();
    std::fs::set_permissions(to, std::fs::metadata(from).unwrap().permissions()).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let target = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy(&e.path(), &target);
        } else {
            std::fs::copy(e.path(), target).unwrap();
        }
    }
}

#[cfg(unix)]
fn change(data: &[u8], op: &str, at: f64, byte: Option<u64>) -> Vec<u8> {
    let pick = |len: usize| ((at * len as f64) as usize).min(len.saturating_sub(1));
    let mut out = data.to_vec();
    if matches!(op, "drop_line" | "dup_line" | "swap_lines") {
        let mut lines: Vec<&[u8]> = data.split_inclusive(|b| *b == b'\n').collect();
        let i = pick(lines.len());
        match op {
            "drop_line" => {
                lines.remove(i);
            }
            "dup_line" => {
                let line = lines[i];
                lines.insert(i, line);
            }
            _ => {
                let j = if i + 1 < lines.len() {
                    i + 1
                } else {
                    i.saturating_sub(1)
                };
                lines.swap(i, j);
            }
        }
        return lines.concat();
    }
    let i = pick(out.len());
    match op {
        "none" => {}
        "flip" => out[i] ^= 1,
        "delete" => {
            out.remove(i);
        }
        "insert" => out.insert(
            i,
            byte.and_then(|b| u8::try_from(b).ok())
                .expect("refused: an insert needs a byte"),
        ),
        "truncate" => out.truncate(i),
        _ => panic!("refused: unknown operation"),
    }
    out
}

#[cfg(unix)]
/// The counts for the set in `bytes`; nothing is parsed unless the bytes have the hash `sha`.
fn round(bytes: &[u8], sha: &str) -> Value {
    assert!(
        hex::encode(Sha256::digest(bytes)) == sha,
        "refused: the SHA-256 hash of the file is not the given one; nothing was parsed"
    );
    let set: Value = serde_json::from_slice(bytes).expect("refused: not valid JSON");
    assert!(
        set["schema"] == "ledger-tamper-v1",
        "refused: not a ledger-tamper-v1 set"
    );
    let records = set["records"]
        .as_u64()
        .filter(|n| (1..=50).contains(n))
        .expect("refused: records");
    let cases = set["cases"]
        .as_array()
        .filter(|c| !c.is_empty())
        .expect("refused: no cases");

    let work = tempfile::tempdir().unwrap();
    let (node, anchor) = (work.path().join("node"), work.path().join("anchor"));
    let (n, a) = (node.to_str().unwrap(), anchor.to_str().unwrap());
    assert!(gate(&["init", "--dir", n], b""), "init failed");
    for i in 0..records {
        let request = json!({"label": "nl_query", "decision": "allow", "reason": "guard_passed",
            "input": format!("synthetic {i}"), "output": "o", "run_id": format!("t-{i}"), "provider": "vertex",
            "model_id": "m", "input_tokens": 1, "output_tokens": 1, "cost_micro_usd": 1, "ts": 1_700_000_000 + i});
        assert!(
            gate(&["record", "--dir", n], request.to_string().as_bytes()),
            "record failed"
        );
    }
    assert!(
        gate(
            &["anchor", "export", "--dir", n, "--out", a, "--signed"],
            b""
        ),
        "no anchor"
    );
    assert!(
        gate(&["check", "--dir", n, "--anchor", a], b""),
        "the untouched ledger does not check"
    );

    let mut ids = std::collections::BTreeSet::new();
    let mut classes: BTreeMap<String, (u64, u64, u64, u64, Vec<String>)> = BTreeMap::new();
    for (k, case) in cases.iter().enumerate() {
        let text = |f: &str| case[f].as_str().expect("refused: a malformed case");
        let (id, class, target, op, expect) = (
            text("id"),
            text("class"),
            text("target"),
            text("op"),
            text("expect"),
        );
        let at = case["at"]
            .as_f64()
            .filter(|x| (0.0..=1.0).contains(x))
            .expect("refused: at");
        assert!(
            ids.insert(id) && matches!(expect, "refuse" | "accept"),
            "refused: a malformed case"
        );
        let dir = work.path().join(format!("c{k}"));
        let own = work.path().join(format!("a{k}"));
        copy(&node, &dir);
        std::fs::copy(&anchor, &own).unwrap();
        let path = match target {
            "anchor" => own.clone(),
            "records" | "checkpoints" => dir.join("ledger").join(format!("{target}.log")),
            _ => panic!("refused: unknown target"),
        };
        let data = std::fs::read(&path).unwrap();
        let new = change(&data, op, at, case["byte"].as_u64());
        assert!(
            op == "none" || new != data,
            "refused: case {id} changes nothing"
        );
        std::fs::write(&path, new).unwrap();
        let accepted = gate(
            &[
                "check",
                "--dir",
                dir.to_str().unwrap(),
                "--anchor",
                own.to_str().unwrap(),
            ],
            b"",
        );
        let t = classes.entry(class.into()).or_default();
        t.0 += 1;
        t.1 += u64::from(expect == "refuse");
        if accepted != (expect == "accept") {
            if accepted {
                t.2 += 1;
            } else {
                t.3 += 1;
            }
            t.4.push(id.into());
        }
    }
    let classes: BTreeMap<_, _> = classes
        .into_iter()
        .map(|(k, (n, expect_refuse, wrong_accept, wrong_refuse, failed))| {
            (k, json!({"n": n, "expect_refuse": expect_refuse, "accepted_wrongly": wrong_accept, "refused_wrongly": wrong_refuse, "failed": failed}))
        })
        .collect();
    json!({"schema": "ledger-tamper-report-v1", "set_sha256": sha, "records": records, "cases": cases.len(), "classes": classes})
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
#[ignore = "a round on a given set: see the head of this file"]
fn the_round_on_the_given_set() {
    let var = |n: &str| std::env::var(n).expect("refused: a round variable is not set");
    let (set, sha, out) = (
        var("LEDGER_ROUND_SET"),
        var("LEDGER_ROUND_SHA256"),
        var("LEDGER_ROUND_REPORT"),
    );
    // claimed before the set is read: a set is run once
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&out)
        .expect("refused: a report already exists there, or it cannot be created");
    let report = round(
        &std::fs::read(set).expect("refused: the set cannot be read"),
        &sha,
    );
    serde_json::to_writer_pretty(file, &report).unwrap();
    println!("{report}");
}

#[cfg(unix)]
const DEV: &[u8] = include_bytes!("fixtures/ledger_round_dev.json");

#[cfg(unix)]
fn failed(report: &Value) -> Vec<String> {
    report["classes"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|c| c["failed"].as_array().unwrap())
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn the_runner_finds_nothing_wrong_on_the_development_set() {
    let report = round(DEV, &hex::encode(Sha256::digest(DEV)));
    assert!(report["cases"].as_u64().unwrap() >= 55);
    assert_eq!(failed(&report), Vec::<String>::new());
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn the_runner_counts_a_wrong_answer_in_each_direction() {
    let set = br#"{"schema":"ledger-tamper-v1","records":3,"cases":[
        {"id":"a","class":"c","target":"records","op":"none","at":0,"expect":"refuse"},
        {"id":"b","class":"c","target":"records","op":"flip","at":0.5,"expect":"accept"}]}"#;
    let report = round(set, &hex::encode(Sha256::digest(set)));
    assert_eq!(report["classes"]["c"]["accepted_wrongly"], 1);
    assert_eq!(report["classes"]["c"]["refused_wrongly"], 1);
    assert_eq!(failed(&report), ["a", "b"]);
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
#[should_panic(expected = "nothing was parsed")]
fn the_runner_refuses_a_set_with_another_hash() {
    round(DEV, &"0".repeat(64));
}
