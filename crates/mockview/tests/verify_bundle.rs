//! `entropa-mockview verify-bundle`: an exported bundle checked offline, with an optional expected log key and witness pin
//! file. Exit 0 verified, 1 refused, 2 usage. Refusals are fixed sentences and no key or file text is printed.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_witness::log_id_for;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;

const GOLDEN: &str = include_str!("../../explorer/tests/golden/bundle_seed1_n5.json");

fn golden() -> Value {
    serde_json::from_str(GOLDEN).unwrap()
}
fn fp() -> String {
    golden()["log"]["fingerprint"].as_str().unwrap().to_string()
}
fn witness_key() -> String {
    let g = golden();
    let a = g["actors"].as_array().unwrap();
    let w = a.iter().find(|a| a["handle"] == "witness-azure").unwrap();
    w["pubkey_hex"].as_str().unwrap().to_string()
}
fn silent_key() -> String {
    "ab".repeat(1952)
}
fn listed() -> usize {
    let n = golden()["witnesses"].as_array().unwrap().len();
    assert!(n > 0, "the golden bundle is witnessed");
    n
}
fn pin_file(keys: &[&str]) -> String {
    let list: Vec<Value> = keys
        .iter()
        .map(|k| json!({"key_id": log_id_for(k), "pubkey_hex": k}))
        .collect();
    json!({ "witnesses": list }).to_string()
}
fn file(name: &str, text: &[u8]) -> PathBuf {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("vb-{}-{name}", std::process::id()));
    std::fs::write(&p, text).unwrap();
    p
}
fn run(args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_entropa-mockview"))
        .arg("verify-bundle")
        .args(args)
        .output()
        .unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}
fn s(p: &std::path::Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn vb1_a_bundle_verifies_and_says_the_log_key_was_not_pinned() {
    let b = file("vb1.json", GOLDEN.as_bytes());
    let (code, out, err) = run(&[s(&b)]);
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("OK records="), "{out}");
    assert!(
        out.contains(&format!("Log key {} (not pinned", fp())),
        "{out}"
    );
    let claimed = format!(
        "Witness statements claimed by the bundle (not checked against your keys): {}",
        listed()
    );
    assert!(out.contains(&claimed), "{out}");
}

#[test]
fn vb2_the_expected_log_key_is_checked() {
    let b = file("vb2.json", GOLDEN.as_bytes());
    let (code, out, err) = run(&[s(&b), "--log-key", &fp()]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains(&format!("Log key {} (pinned)", fp())), "{out}");
    let first = if fp().starts_with('0') { '1' } else { '0' };
    let other = format!("{first}{}", &fp()[1..]);
    let (code, out, err) = run(&[s(&b), "--log-key", &other]);
    assert_eq!((code, out.as_str()), (1, ""), "{err}");
    assert_eq!(err, "refused: the bundle does not verify\n");
    let (code, _, err) = run(&[s(&b), "--log-key", "nope"]);
    assert_eq!(code, 1);
    assert_eq!(
        err,
        "refused: the log key is not a 16-character fingerprint\n"
    );
}

#[test]
fn vb3_pinned_witnesses_are_counted_and_the_silent_ones_are_named() {
    let b = file("vb3.json", GOLDEN.as_bytes());
    let w = witness_key();
    let silent = silent_key();
    let p = file("vb3-pins.json", pin_file(&[&w, &silent]).as_bytes());
    let (code, out, err) = run(&[s(&b), "--log-key", &fp(), "--witness-pins", s(&p)]);
    assert_eq!(code, 0, "{err}");
    let counted = format!(
        "Statements from your pinned witnesses: {}, others listed: 0",
        listed()
    );
    assert!(out.contains(&counted), "{out}");
    let named: Vec<&str> = out
        .lines()
        .filter_map(|l| l.strip_prefix("Pinned witness without a statement: "))
        .collect();
    assert_eq!(named, [&log_id_for(&silent)[..16]], "{out}");
    // the order of the entries in the pin file changes nothing
    let q = file("vb3-pins-b.json", pin_file(&[&silent, &w]).as_bytes());
    let again = run(&[s(&b), "--log-key", &fp(), "--witness-pins", s(&q)]);
    assert_eq!(again, (code, out, err));
}

#[test]
fn vb4_a_changed_bundle_a_bad_pin_file_and_oversize_files_are_refused_without_their_text() {
    let w = witness_key();
    let b = file("vb4.json", GOLDEN.as_bytes());
    let mut changed = golden();
    changed["records"][0]["summary"] = json!("PLANTED-MARKER");
    let bad = file("vb4-changed.json", changed.to_string().as_bytes());
    let (code, out, err) = run(&[s(&bad)]);
    assert_eq!((code, out.as_str()), (1, ""), "{err}");
    assert!(!err.contains("PLANTED-MARKER"), "{err}");
    let junk = file("vb4-junk.json", b"{\"PLANTED-MARKER\":1}");
    let (code, _, err) = run(&[s(&junk)]);
    assert_eq!((code, err.as_str()), (1, "refused: not a valid bundle\n"));
    let big = file("vb4-big.json", &vec![b' '; 5 * 1024 * 1024 + 1]);
    let (code, _, err) = run(&[s(&big)]);
    assert_eq!(
        (code, err.as_str()),
        (1, "refused: the bundle is larger than 5 MiB\n")
    );
    let pins_text = pin_file(&[&w, &w]);
    let twice = file("vb4-twice.json", pins_text.as_bytes());
    let (code, out, err) = run(&[s(&b), "--log-key", &fp(), "--witness-pins", s(&twice)]);
    assert_eq!((code, out.as_str()), (1, ""));
    assert_eq!(err, "refused: not a valid witness pin file\n");
    assert!(!err.contains(&w[..32]));
    let big_pins = file("vb4-bigpins.json", &vec![b' '; 256 * 1024 + 1]);
    let (code, _, err) = run(&[s(&b), "--log-key", &fp(), "--witness-pins", s(&big_pins)]);
    assert_eq!(
        (code, err.as_str()),
        (1, "refused: the pin file is larger than 256 KiB\n")
    );
    let (code, _, err) = run(&["/nonexistent/PLANTED-MARKER"]);
    assert_eq!(
        (code, err.as_str()),
        (1, "refused: the bundle file cannot be read\n")
    );
}

#[test]
fn vb5_wrong_arguments_are_usage_errors() {
    let b = file("vb5.json", GOLDEN.as_bytes());
    let p = file("vb5-pins.json", pin_file(&[&witness_key()]).as_bytes());
    for args in [
        vec![],
        vec![s(&b), "--witness-pins", s(&p)],
        vec![s(&b), "--log-key"],
        vec![s(&b), "--other", "x"],
        vec![s(&b), "--log-key", "a", "--log-key", "b"],
    ] {
        let (code, out, err) = run(&args);
        assert_eq!((code, out.as_str()), (2, ""), "{args:?}");
        assert!(err.starts_with("usage: "), "{args:?} {err}");
    }
}
