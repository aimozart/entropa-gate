//! F2 replay: the event fuzz target's oracles (fuzz/fuzz_targets/event_check.rs) over every seed, as a normal test.
//! Seeds: one signed event, and that event with one field set to a known-bad or boundary value, with keys reordered,
//! with a duplicate or escaped duplicate key, and with whitespace.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, dead_code)]
mod common;
use common::*;
use entropa_core::Probe;
use entropa_ledger::{encode_event, sign_event};

include!("../fuzz/fuzz_targets/event_check.rs");

fn payload() -> String {
    let probe = Probe::from_signing_key_hex(&"0f".repeat(32)).unwrap();
    must(encode_event(&must(sign_event(
        &probe,
        &sample_fields(&probe),
    ))))
}

#[test]
fn fe1_a_signed_event_meets_the_oracles() {
    check_event(&payload());
}

#[test]
fn fe4_every_version_2_event_and_its_damaged_forms_meet_the_oracles() {
    let v: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("vectors/event_v2.json")).unwrap();
    for c in &v {
        let t = c["text"].as_str().unwrap();
        check_event(t);
        assert!(entropa_ledger::decode_any(t).is_ok(), "{}", c["name"]);
        for i in 0..t.len() {
            check_event(&t[..i]);
            check_event(&format!("{}{}", &t[..i], &t[i + 1..]));
        }
    }
}

#[test]
fn fe2_boundary_values_meet_the_oracles() {
    let p = payload();
    let v: serde_json::Value = serde_json::from_str(&p).unwrap();
    let values = [
        "0",
        "-0",
        "-1",
        "1.0",
        "1e3",
        "9007199254740991",
        "9007199254740992",
        "18446744073709551616",
        "null",
        "true",
        "\"1\"",
        "\"\"",
        "[]",
        "{}",
        "\"A\"",
    ];
    let long = |n: usize| format!("\"{}\"", "a".repeat(n));
    let mut extra = vec![long(64), long(65)];
    extra.extend(values.iter().map(|s| s.to_string()));
    let mut paths: Vec<Vec<String>> = Vec::new();
    for (k, val) in v.as_object().unwrap() {
        paths.push(vec![k.clone()]);
        if let Some(o) = val.as_object() {
            for k2 in o.keys() {
                paths.push(vec![k.clone(), k2.clone()]);
            }
        }
    }
    for path in &paths {
        for x in &extra {
            let marker = "\"zz-slot-marker\"";
            let mut t = v.clone();
            let mut s2 = &mut t;
            for k in path {
                s2 = s2.get_mut(k).unwrap();
            }
            *s2 = serde_json::json!("zz-slot-marker");
            let text = entropa_ledger_canonical(&t).replace(marker, x);
            check_event(&text);
        }
    }
}

/// Canonical text with keys sorted (serde_json's map is sorted without the preserve_order feature).
fn entropa_ledger_canonical(v: &serde_json::Value) -> String {
    v.to_string()
}

#[test]
fn fe3_reshaped_payloads_meet_the_oracles() {
    let p = payload();
    let first_key_end = p.find(':').unwrap();
    let first = &p[1..first_key_end];
    let dup = format!("{{{first}:null,{}", &p[1..]);
    let c = first.chars().nth(1).unwrap();
    let esc = format!("{{\"\\u{:04x}{}:null,{}", c as u32, &first[2..], &p[1..]);
    let spaced = p.replace(",\"", ", \"");
    let mut v: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&p).unwrap();
    let sig = v.remove("sig").unwrap();
    let mut reordered = String::from("{\"sig\":");
    reordered.push_str(&sig.to_string());
    for (k, val) in &v {
        reordered.push_str(&format!(",{}:{}", serde_json::Value::from(k.clone()), val));
    }
    reordered.push('}');
    let seeds = [
        ("duplicate key", dup),
        ("escaped duplicate key", esc),
        ("space after commas", spaced),
        ("sig first", reordered),
        ("leading space", format!(" {p}")),
        ("trailing newline", format!("{p}\n")),
        ("byte order mark", format!("\u{feff}{p}")),
        ("empty", String::new()),
    ];
    let broken: Vec<&str> = seeds
        .iter()
        .filter(|(_, t)| std::panic::catch_unwind(|| check_event(t)).is_err())
        .map(|(name, _)| *name)
        .collect();
    assert!(
        broken.is_empty(),
        "seeds that break the oracles: {broken:?}"
    );
}
