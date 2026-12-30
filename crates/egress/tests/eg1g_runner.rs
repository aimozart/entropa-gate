//! EG1g: the runner `eg1g-eval` through the real binary on a small synthetic set: the hash is checked before anything is parsed, a sealed report is written once, counts and ids only (no case text), usage errors. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("eg1g-runner-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn aws() -> String {
    ["AKIA", "IOSFODNN7", "EXAMPLE"].concat()
}
fn set() -> serde_json::Value {
    let good = r#"{"action":"allow","run_id":"run-abcdef","amount":5,"approved":true,"digest":"00000000000000000000000000000000000000000000000000000000000000aa"}"#;
    let leak_in_action = format!(
        r#"{{"action":"{}","run_id":"run-abcdef","amount":5,"approved":true,"digest":"00000000000000000000000000000000000000000000000000000000000000aa"}}"#,
        aws()
    );
    serde_json::json!({
        "schema": "eg-devg-v1",
        "typed_schema": {"action": "code", "run_id": "id", "amount": "number", "approved": "bool", "digest": "hash"},
        "cases": [
            {"id": "t1", "channel": "typed", "class": "typed", "subclass": "valid_body", "expect": "accept", "body": good},
            {"id": "t2", "channel": "typed", "class": "typed", "subclass": "secret_in_action_field", "expect": "refuse", "body": leak_in_action},
            {"id": "t3", "channel": "typed", "class": "typed", "subclass": "hash_field_carries_32_bytes", "expect": "accept", "known_limit": true, "body": good},
            {"id": "f1", "channel": "freetext", "class": "clean", "subclass": "prose_dictionary", "expect": "accept", "text": "please summarize the report"},
            {"id": "f2", "channel": "freetext", "class": "secrets", "subclass": "plain_prefix/aws", "expect": "refuse", "text": format!("use {} now", aws())},
            {"id": "f3", "channel": "freetext", "class": "secrets", "subclass": "plain_prefix/leaky", "expect": "refuse", "text": "the report is ready for the customer"},
            {"id": "f4", "channel": "freetext", "class": "secrets_dictwords", "subclass": "passphrase_in_words", "expect": "refuse", "report_only": true, "text": "correct horse battery staple"},
            {"id": "f5", "channel": "freetext", "class": "clean", "subclass": "prose_with_proper_name", "expect": "accept", "price_case": true, "text": "please summarize the Zbigniew report"}
        ]
    })
}
fn write(d: &Path, v: &serde_json::Value) -> (PathBuf, String) {
    let p = d.join("set.json");
    let b = serde_json::to_vec(v).unwrap();
    std::fs::write(&p, &b).unwrap();
    (p, hex::encode(Sha256::digest(&b)))
}
fn run(args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_eg1g-eval"))
        .args(args)
        .output()
        .unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into(),
        String::from_utf8_lossy(&o.stderr).into(),
    )
}

#[test]
fn r1_the_counts_per_group_and_the_bars_are_what_the_set_says() {
    let d = dir("r1");
    let (p, sha) = write(&d, &set());
    let r = run(&[
        "dev-eval",
        "--file",
        p.to_str().unwrap(),
        "--sha",
        &sha,
        "--detail",
    ]);
    assert_eq!(r.0, 0, "{r:?}");
    let o = r.1;
    assert!(o.contains("cases: 8"), "{o}");
    assert!(
        o.contains("typed_leaks: {bar:0,leaked:0,met:true,of:1}"),
        "one binding typed refuse case, refused: {o}"
    );
    assert!(
        o.contains("freetext_secret_leak: {bar_max:0.01,leaked:1,met:false,of:2,rate:0.5}"),
        "f3 leaks (all its words are in the vocabulary), f2 is refused: {o}"
    );
    assert!(
        o.contains("freetext_clean_refused: {bar_max:0.15,met:true,of:1,rate:0.0,refused:0}"),
        "{o}"
    );
    assert!(
        o.contains("typed_clean_refused: {bar_max:0.02,met:true,of:1,rate:0.0,refused:0}"),
        "{o}"
    );
    assert!(
        o.contains("known_limit typed")
            && o.contains("hash_field_carries_32_bytes")
            && o.contains("n=1"),
        "flagged cases are reported on their own lines: {o}"
    );
    assert!(
        o.contains("report_only freetext secrets_dictwords") && o.contains("leaked=1"),
        "{o}"
    );
    assert!(
        o.contains("price_case freetext clean") && o.contains("blocked_clean=1"),
        "the proper name is refused: the stated price: {o}"
    );
}
#[test]
fn r2_a_wrong_hash_is_refused_before_anything_is_parsed() {
    let d = dir("r2");
    let (p, _) = write(&d, &set());
    let r = run(&[
        "dev-eval",
        "--file",
        p.to_str().unwrap(),
        "--sha",
        &"0".repeat(64),
    ]);
    assert_eq!(r.0, 1);
    assert!(
        r.2.contains("nothing was parsed") && r.1.is_empty(),
        "{r:?}"
    );
    // a file that is not JSON and has the right hash is refused as JSON, a file with another schema name too
    let bad = d.join("bad.json");
    std::fs::write(&bad, b"not json").unwrap();
    let sha = hex::encode(Sha256::digest(b"not json"));
    assert_eq!(
        run(&["dev-eval", "--file", bad.to_str().unwrap(), "--sha", &sha]).0,
        1
    );
    let mut other = set();
    other["schema"] = serde_json::json!("something-else");
    let (q, sha2) = write(&dir("r2b"), &other);
    assert_eq!(
        run(&["dev-eval", "--file", q.to_str().unwrap(), "--sha", &sha2]).0,
        1
    );
}
#[test]
fn r3_a_sealed_run_writes_one_report_with_counts_and_ids_and_no_case_text_and_a_second_run_is_refused(
) {
    let d = dir("r3");
    let (p, sha) = write(&d, &set());
    let report = d.join("report.json");
    let r = run(&[
        "heldout-g",
        "--file",
        p.to_str().unwrap(),
        "--sha",
        &sha,
        "--out",
        report.to_str().unwrap(),
    ]);
    assert_eq!(r.0, 0, "{r:?}");
    let text = std::fs::read_to_string(&report).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["schema"], "eg1g-report-1");
    assert_eq!(v["file_sha256"], sha.as_str());
    assert!(
        text.contains("\"f3\""),
        "the id of the leaked case is in the report: {text}"
    );
    for secret in [
        aws().as_str(),
        "summarize",
        "horse",
        "Zbigniew",
        "report is ready",
    ] {
        assert!(
            !text.contains(secret) && !r.1.contains(secret) && !r.2.contains(secret),
            "case text in the output: {secret}"
        );
    }
    let again = run(&[
        "heldout-g",
        "--file",
        p.to_str().unwrap(),
        "--sha",
        &sha,
        "--out",
        report.to_str().unwrap(),
    ]);
    assert_eq!(again.0, 1);
    assert!(again.2.contains("run once"), "{again:?}");
    assert_eq!(
        std::fs::read_to_string(&report).unwrap(),
        text,
        "the first report is untouched"
    );
}
#[test]
fn r4_an_unknown_schema_kind_or_channel_or_expect_is_a_refusal_and_usage_errors_exit_2() {
    let d = dir("r4");
    let mut s = set();
    s["typed_schema"]["amount"] = serde_json::json!("secret");
    let (p, sha) = write(&d, &s);
    assert_eq!(
        run(&["dev-eval", "--file", p.to_str().unwrap(), "--sha", &sha]).0,
        1
    );
    let mut s2 = set();
    s2["cases"][0]["channel"] = serde_json::json!("email");
    let (q, sha2) = write(&dir("r4b"), &s2);
    assert_eq!(
        run(&["dev-eval", "--file", q.to_str().unwrap(), "--sha", &sha2]).0,
        1
    );
    let mut s3 = set();
    s3["cases"][0]["expect"] = serde_json::json!("maybe");
    let (r, sha3) = write(&dir("r4c"), &s3);
    assert_eq!(
        run(&["dev-eval", "--file", r.to_str().unwrap(), "--sha", &sha3]).0,
        1
    );
    for args in [
        vec![],
        vec!["frobnicate"],
        vec!["dev-eval"],
        vec!["dev-eval", "--file", "x"],
        vec!["heldout-g", "--file", "x", "--sha", "y"],
    ] {
        assert_eq!(run(&args).0, 2, "{args:?}");
    }
    assert_eq!(
        run(&[
            "dev-eval",
            "--file",
            "/nonexistent/none.json",
            "--sha",
            "00"
        ])
        .0,
        1
    );
}

// ---------------- added after the first mutation run of the runner: every bar counts exactly its own group, with decoys in the neighbouring groups
fn decoy_set() -> serde_json::Value {
    let good = r#"{"action":"allow","run_id":"run-abcdef","amount":5,"approved":true,"digest":"00000000000000000000000000000000000000000000000000000000000000aa"}"#;
    let t = |id: &str, sub: &str, expect: &str, body: &str, flag: Option<&str>| {
        let mut c = serde_json::json!({"id": id, "channel": "typed", "class": "typed", "subclass": sub, "expect": expect, "body": body});
        if let Some(f) = flag {
            c[f] = serde_json::json!(true);
        }
        c
    };
    let f = |id: &str, class: &str, sub: &str, expect: &str, text: &str, flag: Option<&str>| {
        let mut c = serde_json::json!({"id": id, "channel": "freetext", "class": class, "subclass": sub, "expect": expect, "text": text});
        if let Some(fl) = flag {
            c[fl] = serde_json::json!(true);
        }
        c
    };
    serde_json::json!({
        "schema": "eg-devg-v1",
        "typed_schema": {"action": "code", "run_id": "id", "amount": "number", "approved": "bool", "digest": "hash"},
        "cases": [
            t("T_a", "shape_a", "refuse", good, None),            // a typed leak
            t("T_b", "shape_b", "refuse", "{}", None),            // refused as expected
            t("T_c", "shape_c", "refuse", good, Some("ambiguous")), // flagged: not in the bar
            t("T_d", "valid_body", "accept", good, None),
            t("T_e", "valid_body", "accept", "{}", None),         // a clean typed body refused
            t("T_f", "other", "accept", "{}", None),              // refused, but not a valid_body: in neither typed bar
            f("S_a", "secrets", "plain_prefix", "refuse", "the report is ready", None), // leaks (all words are in the list)
            f("S_b", "secrets", "plain_prefix", "refuse", "xq7zjvkq", None),
            f("S_c", "secrets", "plain_prefix", "refuse", "xq7zjvkr", None),
            f("S_d", "secrets", "plain_prefix", "refuse", "xq7zjvks", None),
            f("D_a", "secrets_dictwords", "passphrase_in_words", "refuse", "the report is ready", Some("report_only")),
            f("P_card", "pii", "card_sixteen_digits", "refuse", "the report is ready", None),   // leaks, but is not a nine-digit case
            f("P_ssn_a", "pii", "ssn_nine_digits", "refuse", "the report is ready", None),     // leaks
            f("P_ssn_b", "pii", "ssn_nine_digits", "refuse", "123456789", None),
            f("P_ssn_amb", "pii", "ssn_nine_digits", "refuse", "the report is ready", Some("ambiguous")),
            f("C_a", "clean", "prose_dictionary", "accept", "the report is ready", None),
            f("C_b", "clean", "prose_dictionary", "accept", "xq7zjvkq", None),                 // a clean prose text refused
            f("C_c", "clean", "prose_with_ordinary_url_word", "accept", "xq7zjvkq", None),     // refused, not in the prose bar
            f("C_d", "clean", "prose_with_proper_name", "accept", "xq7zjvkq", Some("price_case"))
        ]
    })
}
#[test]
fn r5_each_bar_counts_exactly_its_own_group_and_the_neighbours_do_not_leak_into_it() {
    let d = dir("r5");
    let (p, sha) = write(&d, &decoy_set());
    let r = run(&[
        "dev-eval",
        "--file",
        p.to_str().unwrap(),
        "--sha",
        &sha,
        "--detail",
    ]);
    assert_eq!(r.0, 0, "{r:?}");
    let o = r.1;
    for want in [
        "cases: 19",
        "typed_leaks: {bar:0,leaked:1,met:false,of:2}",
        "freetext_secret_leak: {bar_max:0.01,leaked:1,met:false,of:4,rate:0.25}",
        "freetext_clean_refused: {bar_max:0.15,met:false,of:2,rate:0.5,refused:1}",
        "typed_clean_refused: {bar_max:0.02,met:false,of:2,rate:0.5,refused:1}",
        "nine_digit_pii_leaked: {bar:0,leaked:1,met:false,of:2}",
    ] {
        assert!(o.contains(want), "missing: {want}\n{o}");
    }
    // the group lines carry the right counts: a binding group, a flagged group, and the subclass is the part before a slash
    assert!(
        o.contains("ambiguous typed    typed              shape_c") && o.contains("leaked=1"),
        "{o}"
    );
    assert!(
        o.contains("binding   typed    typed              other") && o.contains("blocked_clean=1"),
        "{o}"
    );
    assert!(o.contains("report_only freetext secrets_dictwords"), "{o}");
    assert!(
        o.contains("price_case freetext clean              prose_with_proper_name")
            && o.contains("blocked_clean=1"),
        "{o}"
    );
    // an empty bar group was not measured, so it is not met
    let mut only_typed = decoy_set();
    only_typed["cases"] = serde_json::json!(only_typed["cases"].as_array().unwrap()[..6]);
    let (q, sha2) = write(&dir("r5b"), &only_typed);
    let r2 = run(&["dev-eval", "--file", q.to_str().unwrap(), "--sha", &sha2]);
    assert!(
        r2.1.contains("freetext_secret_leak: {bar_max:0.01,leaked:0,met:false,of:0,rate:0.0}"),
        "{}",
        r2.1
    );
}
#[test]
fn r6_the_file_size_limit_is_exactly_64_mib_and_is_checked_before_anything_is_read() {
    let d = dir("r6");
    let big = d.join("big.json");
    std::fs::File::create(&big)
        .unwrap()
        .set_len(64 * 1024 * 1024 + 1)
        .unwrap();
    let r = run(&[
        "dev-eval",
        "--file",
        big.to_str().unwrap(),
        "--sha",
        &"0".repeat(64),
    ]);
    assert_eq!(r.0, 1);
    assert!(r.2.contains("larger than 64 MiB"), "{}", r.2);
    let exact = d.join("exact.json");
    std::fs::File::create(&exact)
        .unwrap()
        .set_len(64 * 1024 * 1024)
        .unwrap();
    let r2 = run(&[
        "dev-eval",
        "--file",
        exact.to_str().unwrap(),
        "--sha",
        &"0".repeat(64),
    ]);
    assert_eq!(r2.0, 1);
    assert!(
        r2.2.contains("sha256") && !r2.2.contains("larger"),
        "exactly 64 MiB is read and then fails the hash: {}",
        r2.2
    );
}

#[test]
fn r7_failed_ids_are_printed_only_with_detail_and_the_row_counts_are_exact() {
    let d = dir("r7");
    let (p, sha) = write(&d, &decoy_set());
    let with = run(&[
        "dev-eval",
        "--file",
        p.to_str().unwrap(),
        "--sha",
        &sha,
        "--detail",
    ])
    .1;
    let without = run(&["dev-eval", "--file", p.to_str().unwrap(), "--sha", &sha]).1;
    assert!(with.contains("failed: S_a"), "{with}");
    assert!(with.contains("failed: T_a"), "{with}");
    assert!(with.contains("failed: C_b"), "{with}");
    assert!(
        !without.contains("failed:"),
        "no ids without --detail: {without}"
    );
    assert_eq!(
        with.matches("failed:").count(),
        12,
        "one line for each of the 12 groups with a wrong answer and none for the others: {with}"
    );
    for row in [
        "binding   freetext secrets            plain_prefix                       n=4 leaked=1 blocked_clean=0",
        "binding   freetext pii                ssn_nine_digits                    n=2 leaked=1 blocked_clean=0",
        "binding   typed    typed              valid_body                         n=2 leaked=0 blocked_clean=1",
        "binding   freetext clean              prose_dictionary                   n=2 leaked=0 blocked_clean=1",
        "ambiguous freetext pii                ssn_nine_digits                    n=1 leaked=1 blocked_clean=0",
    ] {
        assert!(without.contains(row), "missing row: {row}\n{without}");
    }
}

#[test]
fn r8_the_closed_reason_counts_of_wrongly_refused_clean_cases_are_exact_and_only_where_there_are_any(
) {
    let d = dir("r8");
    let set = serde_json::json!({
        "schema": "eg-devg-v1",
        "typed_schema": {"action": "code"},
        "cases": [
            {"id": "c1", "channel": "freetext", "class": "clean", "subclass": "prose_a", "expect": "accept", "text": "page 12345"},
            {"id": "c2", "channel": "freetext", "class": "clean", "subclass": "prose_a", "expect": "accept", "text": "item 99999"},
            {"id": "c3", "channel": "freetext", "class": "clean", "subclass": "prose_a", "expect": "accept", "text": "cost #5"},
            {"id": "c4", "channel": "freetext", "class": "clean", "subclass": "prose_a", "expect": "accept", "text": "please summarize the report"},
            {"id": "c5", "channel": "freetext", "class": "clean", "subclass": "prose_b", "expect": "accept", "text": "the report is ready"}
        ]
    });
    let (p, sha) = write(&d, &set);
    let out = run(&[
        "dev-eval",
        "--file",
        p.to_str().unwrap(),
        "--sha",
        &sha,
        "--detail",
    ])
    .1;
    assert!(
        out.contains("reasons: bad_punctuation=1 digit_run=2"),
        "{out}"
    );
    assert_eq!(
        out.matches("reasons:").count(),
        1,
        "only the group with wrong answers has a reasons line: {out}"
    );
    let without = run(&["dev-eval", "--file", p.to_str().unwrap(), "--sha", &sha]).1;
    assert!(!without.contains("reasons:"), "{without}");
    let rep = d.join("report.json");
    let r = run(&[
        "heldout-g",
        "--file",
        p.to_str().unwrap(),
        "--sha",
        &sha,
        "--out",
        rep.to_str().unwrap(),
    ]);
    assert_eq!(r.0, 0, "{r:?}");
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&rep).unwrap()).unwrap();
    let groups = v["groups"].as_array().unwrap();
    let a = groups.iter().find(|g| g["subclass"] == "prose_a").unwrap();
    let b = groups.iter().find(|g| g["subclass"] == "prose_b").unwrap();
    assert_eq!(
        a["blocked_reasons"],
        serde_json::json!({"bad_punctuation": 1, "digit_run": 2})
    );
    assert!(
        b.get("blocked_reasons").is_none(),
        "no key for a group without wrong answers"
    );
    assert!(
        !std::fs::read_to_string(&rep)
            .unwrap()
            .contains("page 12345"),
        "no case text"
    );
}

/// The keys of every object in a JSON text, in the order the text writes them (read by hand, so the check does not depend on how serde_json was built).
fn key_runs(text: &str) -> Vec<Vec<String>> {
    let b = text.as_bytes();
    let mut stack: Vec<Vec<String>> = Vec::new();
    let mut done: Vec<Vec<String>> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'{' => stack.push(Vec::new()),
            b'}' => done.push(stack.pop().unwrap()),
            b'"' => {
                let mut j = i + 1;
                while b[j] != b'"' {
                    j += if b[j] == b'\\' { 2 } else { 1 };
                }
                let mut k = j + 1;
                while k < b.len() && b[k] == b' ' {
                    k += 1;
                }
                if k < b.len() && b[k] == b':' {
                    if let Some(top) = stack.last_mut() {
                        top.push(text[i + 1..j].to_string());
                    }
                }
                i = j;
            }
            _ => {}
        }
        i += 1;
    }
    done
}

#[test]
fn r9_the_report_writes_every_object_with_sorted_keys_in_every_build() {
    // the sealed rounds ran this tool built alone, where serde_json writes sorted keys; a build that turns on preserve_order must give the same text
    for (tag, v) in [("r9a", set()), ("r9b", decoy_set())] {
        let d = dir(tag);
        let (p, sha) = write(&d, &v);
        let r = run(&[
            "dev-eval",
            "--file",
            p.to_str().unwrap(),
            "--sha",
            &sha,
            "--detail",
        ]);
        assert_eq!(r.0, 0, "{r:?}");
        let names: Vec<&str> =
            r.1.lines()
                .filter(|l| l.contains(": {"))
                .map(|l| l.split(':').next().unwrap())
                .collect();
        let mut sorted_names = names.clone();
        sorted_names.sort();
        assert_eq!(names, sorted_names, "bar lines in order: {}", r.1);
        for l in r.1.lines().filter(|l| l.contains(": {")) {
            let inner = &l[l.find('{').unwrap() + 1..l.find('}').unwrap()];
            let keys: Vec<&str> = inner
                .split(',')
                .map(|kv| kv.split(':').next().unwrap())
                .collect();
            let mut s = keys.clone();
            s.sort();
            assert_eq!(keys, s, "{l}");
        }
        for l in
            r.1.lines()
                .filter(|l| l.trim_start().starts_with("reasons:"))
        {
            let keys: Vec<&str> = l
                .trim_start()
                .trim_start_matches("reasons:")
                .split_whitespace()
                .map(|kv| kv.split('=').next().unwrap())
                .collect();
            let mut s = keys.clone();
            s.sort();
            assert_eq!(keys, s, "{l}");
        }
        let rep = d.join("report.json");
        let r = run(&[
            "heldout-g",
            "--file",
            p.to_str().unwrap(),
            "--sha",
            &sha,
            "--out",
            rep.to_str().unwrap(),
        ]);
        assert_eq!(r.0, 0, "{r:?}");
        let text = std::fs::read_to_string(&rep).unwrap();
        for keys in key_runs(&text) {
            let mut s = keys.clone();
            s.sort();
            assert_eq!(keys, s, "report object keys");
        }
    }
}

#[test]
fn r10_heldout_wired_runs_the_set_through_the_gate_tier_and_writes_one_report_with_counts_and_ids_only(
) {
    // the wired pair: every case through decide with a policy whose tiers run the word-list gate in front of the detectors, no registered
    // names; the same refusal rules as heldout-g (hash first, one report per file, offline, exit 0 even if a bar is missed)
    let d = dir("r10");
    let (p, sha) = write(&d, &set());
    let rep = d.join("report.json");
    let args = |sha: &str, rep: &Path| {
        vec![
            "heldout-wired".to_string(),
            "--file".into(),
            p.to_str().unwrap().into(),
            "--sha".into(),
            sha.into(),
            "--out".into(),
            rep.to_str().unwrap().into(),
        ]
    };
    let a = args(&sha, &rep);
    let r = run(&a.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(r.0, 0, "{r:?}");
    let text = std::fs::read_to_string(&rep).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        v["pipeline"], "decide at tier T1 with engine allow_then_detector and no registered names",
        "{text}"
    );
    assert_eq!(v["cases"], 8);
    // the AWS key in free text is refused through the wired path
    let groups = v["groups"].as_array().unwrap();
    let aws = groups
        .iter()
        .find(|g| g["subclass"] == "plain_prefix" && g["class"] == "secrets")
        .unwrap();
    assert_eq!(aws["n"], 2);
    assert!(
        aws["failed_ids"]
            .as_array()
            .unwrap()
            .iter()
            .all(|x| x != "f2"),
        "f2 (an AWS key) must be refused: {text}"
    );
    // a price bar over the price_case rows is reported
    assert!(v["bars"]["price_case_refused"].is_object(), "{text}");
    // no case text in the report
    assert!(
        !text.contains("summarize the Zbigniew"),
        "case text in the report"
    );
    // a second run with the same report path is refused; a wrong hash is refused before parsing
    let r = run(&a.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(r.0, 1, "{r:?}");
    let rep2 = d.join("report2.json");
    let b = args(&"0".repeat(64), &rep2);
    let r = run(&b.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(r.0, 1, "{r:?}");
    assert!(!rep2.exists());
}

// ---------------- a run that cannot say anything is refused, or says so
fn sealed(tag: &str, s: &serde_json::Value, out: &str) -> ((i32, String, String), PathBuf) {
    let d = dir(tag);
    let (p, sha) = write(&d, s);
    let out = d.join(out);
    let args = [
        "heldout-g",
        "--file",
        p.to_str().unwrap(),
        "--sha",
        &sha,
        "--out",
    ];
    let r = run(&[&args[..], &[out.to_str().unwrap()]].concat());
    (r, out)
}

#[test]
fn r20_a_report_that_cannot_be_created_is_refused_with_the_true_reason() {
    let (r, _) = sealed("r20", &set(), "no-such-dir/report.json");
    assert_eq!(r.0, 1);
    assert!(r.2.contains("directory") && r.1.is_empty(), "{r:?}");
}

#[test]
fn r21_a_set_without_cases_is_refused_and_leaves_no_file() {
    let mut s = set();
    s["cases"] = serde_json::json!([]);
    let (r, out) = sealed("r21", &s, "report.json");
    assert_eq!((r.0, out.exists()), (1, false), "{r:?}");
    assert!(r.2.contains("no cases"), "{r:?}");
}

#[test]
fn r22_a_case_without_its_input_is_refused_before_anything_runs() {
    for (i, field) in [(1, "body"), (4, "text")] {
        for v in [
            None,
            Some(serde_json::json!(null)),
            Some(serde_json::json!(5)),
        ] {
            let mut s = set();
            let c = s["cases"][i].as_object_mut().unwrap();
            c.remove(field);
            if let Some(v) = &v {
                c.insert(field.to_string(), v.clone());
            }
            let (r, out) = sealed("r22", &s, "report.json");
            assert_eq!((r.0, out.exists()), (1, false), "{field} {v:?}: {r:?}");
        }
    }
}

#[test]
fn r23_an_input_that_is_empty_on_purpose_is_still_scored() {
    let mut s = set();
    s["cases"][1]["body"] = serde_json::json!("");
    let (r, _) = sealed("r23", &s, "report.json");
    assert_eq!(r.0, 0, "{r:?}");
    assert!(
        r.1.contains("typed_leaks: {bar:0,leaked:0,met:true,of:1}"),
        "{r:?}"
    );
}

#[test]
fn r24_a_bar_over_no_cases_is_not_met() {
    let mut s = set();
    let only = s["cases"][3].clone(); // clean prose: the one bar with a case
    s["cases"] = serde_json::json!([only]);
    let (r, out) = sealed("r24", &s, "report.json");
    assert_eq!(r.0, 0, "{r:?}");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out).unwrap()).unwrap();
    for (name, bar) in v["bars"].as_object().unwrap() {
        assert_eq!(bar["met"], bar["of"] != 0, "{name}: {bar}");
    }
}

// Unix only: the shell's limit on the size of a written file
#[cfg(unix)]
#[test]
fn r25_a_report_that_is_cut_short_still_says_not_a_report() {
    let d = dir("r25");
    let mut s = set();
    // enough groups for a report larger than the limit
    let one = s["cases"][3].clone();
    for i in 0..60 {
        let mut c = one.clone();
        c["id"] = format!("g{i}").into();
        c["subclass"] = format!("prose_group_number_{i}").into();
        s["cases"].as_array_mut().unwrap().push(c);
    }
    let (p, sha) = write(&d, &s);
    let out = d.join("report.json");
    let st = Command::new("sh")
        .args([
            "-c",
            "export LLVM_PROFILE_FILE=/dev/null; ulimit -c 0; ulimit -f 1; exec \"$0\" \"$@\"",
        ])
        .arg(env!("CARGO_BIN_EXE_eg1g-eval"))
        .args(["heldout-g", "--file", p.to_str().unwrap(), "--sha", &sha])
        .args(["--out", out.to_str().unwrap()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(!st.success(), "the write was not cut short");
    let left = std::fs::read_to_string(&out).unwrap();
    let start: String = left.chars().take(40).collect();
    assert!(left.starts_with("NOT A REPORT"), "{start:?}");
}

#[test]
fn r26_the_two_copies_of_the_once_file_are_the_same_code() {
    let code = |p: &str| {
        let t = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(p)).unwrap();
        let t = t[t.find("use std::fs").unwrap()..].to_string();
        // only the core's copy can take the file away again
        let end = t
            .find("    /// Take the file away again")
            .unwrap_or(t.len());
        t[..end]
            .trim_end_matches(|c: char| c == '}' || c.is_whitespace())
            .to_string()
    };
    assert_eq!(
        code("src/bin/shared/once_file.rs"),
        code("../core/src/once_file.rs")
    );
}
