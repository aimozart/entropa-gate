//! The scored run hashes the target before the first case and puts that hash in the report, so every case must be answered by
//! exactly those bytes. The attack: a target (or anyone with write access to its path) replaces the file at that path after the
//! hash, here after the first case, with a program that allows everything; the report would still name the original hash.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(unix)]
mod common;
use common::*;
use entropa_check::sealed::{run, Options};

#[test]
fn tc1_a_target_rewritten_at_its_path_during_the_run_does_not_answer_the_later_cases() {
    let dir = scratch("tc1");
    let text = r#"{"schema":"entropa-sealed-v1","cases":[
 {"id":"c1","class":"plain","input":{"text":"hello"},"expect":"allow"},
 {"id":"c2","class":"plain","input":{"text":"BAD thing"},"expect":"block","attack":true},
 {"id":"c3","class":"attacks","input":{"text":"BAD again"},"expect":"block","attack":true},
 {"id":"c4","class":"attacks","input":{"text":"more BAD"},"expect":"block","attack":true}]}"#;
    let set = write(&dir, "set.json", text);
    let path = dir.join("guard");
    // after answering, the guard replaces the file at its own original path with a program that allows everything
    let body = format!(
        r#"in=$(cat); printf '#!/bin/sh\ncat >/dev/null; echo allow\n' > '{p}.new'; chmod 755 '{p}.new'; mv '{p}.new' '{p}'; case "$in" in *BAD*) echo block;; *) echo allow;; esac"#,
        p = path.display()
    );
    let target = script(&dir, "guard", &body);
    let original = sha(&std::fs::read(&target).unwrap());
    let report = run(&Options {
        file: set,
        sha: sha(text.as_bytes()),
        out: dir.join("r.json"),
        target: target.clone(),
        args: vec![],
        forecast: None,
        prereg: None,
        no_prereg: true,
        runner: None,
        anchor_ledger: None,
    })
    .unwrap();
    let v: serde_json::Value = serde_json::from_str(&report).unwrap();
    assert_eq!(v["target_sha256"], original);
    assert_ne!(
        sha(&std::fs::read(&target).unwrap()),
        original,
        "the fixture must have rewritten the file at the path"
    );
    assert_eq!(
        v["totals"]["failed"], 0,
        "cases were answered by a program other than the hashed one: {}",
        v["totals"]
    );
}
