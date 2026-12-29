//! An export says what became of the witness statements a ledger keeps: a statements file that cannot be read stops the export, and
//! lines that are not statements are counted. An export never shows a damaged file as a ledger without witnesses.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Unix only: used by the test with a symbolic link
#[cfg(unix)]
use entropa_platinum::snapshot;
use entropa_platinum::{export_built, init, log_with, node_signer, verify_with};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn tmp(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "shown-{name}-{}-{nanos}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ))
}

const DEC: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"run-ro","provider":"vertex","model_id":"m-1","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;

/// A node with `n` decisions; returns its directory and public key.
fn node(name: &str, n: usize) -> (PathBuf, String) {
    let d = tmp(name);
    init(&d).unwrap();
    let signer = node_signer(&d).unwrap();
    for _ in 0..n {
        log_with(&d, &*signer, DEC).unwrap();
    }
    let pk = signer.pubkey_hex();
    (d, pk)
}

const FILE: &str = "ledger/witness-statements.jsonl";
const GOOD: &str =
    r#"{"size":1,"root":"ab","witness_pubkey":"cd","witness_time":5,"previous_size":0}"#;

fn export(d: &Path, pk: &str) -> Result<Value, String> {
    let verified = verify_with(d, pk).unwrap();
    export_built(d, "ledger", verified, pk)
}

#[test]
fn ks1_no_statements_file_is_a_ledger_without_statements() {
    let (d, pk) = node("ks1", 1);
    let v = export(&d, &pk).unwrap();
    assert_eq!(v["witnesses"], json!([]));
    assert_eq!(v["witnesses_skipped"], 0);
    assert_eq!(v["witnesses_last_line_cut"], false);
}

#[test]
fn ks2_a_statements_file_that_is_not_text_or_not_a_file_stops_the_export_and_is_named() {
    let (d, pk) = node("ks2", 1);
    std::fs::write(d.join(FILE), [GOOD.as_bytes(), b"\n\xff\n"].concat()).unwrap();
    let text = export(&d, &pk);
    std::fs::remove_file(d.join(FILE)).unwrap();
    std::fs::create_dir(d.join(FILE)).unwrap();
    let folder = export(&d, &pk);
    for e in [text, folder] {
        let e = e.map(|v| v["witnesses"].clone()).unwrap_err();
        assert!(e.contains("witness-statements.jsonl"), "{e}");
    }
}

#[test]
fn ks3_lines_that_are_not_statements_are_counted() {
    let (d, pk) = node("ks3", 1);
    let bad = [
        "",
        "5",
        "[]",
        "{}",
        "{\"size\":1,",
        r#"{"size":"1","root":"ab","witness_pubkey":"cd"}"#,
        r#"{"size":1,"root":7,"witness_pubkey":"cd"}"#,
        r#"{"size":1,"root":"ab"}"#,
    ];
    let mut text = format!("{GOOD}\n");
    for b in bad {
        text += &format!("{b}\n");
    }
    text += &format!("{GOOD}\n");
    std::fs::write(d.join(FILE), text).unwrap();
    let v = export(&d, &pk).unwrap();
    assert_eq!(v["witnesses"].as_array().unwrap().len(), 2, "{v}");
    assert_eq!(v["witnesses_skipped"], bad.len());
    assert_eq!(v["witnesses_last_line_cut"], false);
}

#[test]
fn ks4_a_last_line_cut_by_a_crash_is_allowed_and_said() {
    let (d, pk) = node("ks4", 1);
    for k in 1..GOOD.len() {
        std::fs::write(d.join(FILE), format!("{GOOD}\n{}", &GOOD[..k])).unwrap();
        let v = export(&d, &pk).unwrap();
        assert_eq!(v["witnesses"].as_array().unwrap().len(), 1, "cut at {k}");
        assert_eq!(v["witnesses_skipped"], 0, "cut at {k}");
        assert_eq!(v["witnesses_last_line_cut"], true, "cut at {k}");
    }
    // whole but for its line end: it is a statement
    std::fs::write(d.join(FILE), format!("{GOOD}\n{GOOD}")).unwrap();
    let v = export(&d, &pk).unwrap();
    assert_eq!(v["witnesses"].as_array().unwrap().len(), 2);
    assert_eq!(v["witnesses_last_line_cut"], false);
}

#[test]
fn ks5_only_the_newest_statements_are_shown_and_the_older_ones_are_counted() {
    let (d, pk) = node("ks5", 1);
    let text: String = (0..203)
        .map(|n| GOOD.replace(r#""witness_time":5"#, &format!(r#""witness_time":{n}"#)) + "\n")
        .collect();
    std::fs::write(d.join(FILE), text).unwrap();
    let v = export(&d, &pk).unwrap();
    let shown = v["witnesses"].as_array().unwrap();
    assert_eq!(shown.len(), 200);
    assert_eq!(shown[0]["witness_time"], 3);
    assert_eq!(v["witnesses_older"], 3);
}

// Unix only: makes a symbolic link
#[cfg(unix)]
#[test]
fn ks6_the_copy_an_export_is_made_from_never_leaves_a_statements_file_out() {
    let (d, _) = node("ks6", 1);
    let elsewhere = d.join("elsewhere.jsonl");
    std::fs::write(&elsewhere, format!("{GOOD}\n")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, d.join(FILE)).unwrap();
    let e = match snapshot(&d, "ledger") {
        Ok(s) => panic!(
            "the copy has the file: {}, and nothing said so",
            s.dir().join(FILE).exists()
        ),
        Err(e) => e,
    };
    assert!(e.contains("witness-statements.jsonl"), "{e}");
}
