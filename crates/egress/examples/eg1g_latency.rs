//! EG1g latency of the typed check and the vocabulary gate at 1, 16 and 64 KiB. Shapes: `vocab_prose` (the worst case for the gate: every word is in the base list, so the whole text is scanned and accepted),
//! `late_unknown_word` (an unknown word at the very end: a full scan, then a refusal) and a typed body padded to the size. Prints JSON (percentiles in milliseconds; never any text). Run in release.
//! Usage: cargo run --release --offline -p entropa-egress --example eg1g_latency [runs]
#![allow(missing_docs, clippy::unwrap_used, clippy::print_stdout)]
use entropa_egress::allow::{check_free_text, check_typed, Kind, Schema, Vocabulary};
use serde_json::json;
use std::time::Instant;

fn prose(bytes: usize, tail: &str) -> String {
    let words = [
        "supplier",
        "schedule",
        "review",
        "storage",
        "recovery",
        "deploy",
        "quarter",
        "risk",
        "update",
        "owner",
        "retention",
        "policy",
    ];
    let (mut t, mut i) = (String::new(), 0);
    while t.len() + 40 < bytes {
        t.push_str(words[i % words.len()]);
        t.push(if i % 11 == 10 { '\n' } else { ' ' });
        i += 1;
    }
    t.push_str(tail);
    t
}
fn pct(ms: &mut [f64]) -> serde_json::Value {
    ms.sort_by(|a, b| a.total_cmp(b));
    let at = |q: f64| ms[((ms.len() as f64 * q).ceil() as usize).saturating_sub(1)];
    json!({"p50_ms": at(0.50), "p95_ms": at(0.95), "p99_ms": at(0.99), "max_ms": ms[ms.len() - 1]})
}
fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(200);
    let t0 = Instant::now();
    let vocab = Vocabulary::base();
    let build_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let schema = Schema::new(vec![
        ("kind", Kind::Code(vec!["allow".into()])),
        ("n", Kind::Number(10)),
    ]);
    let mut out = vec![];
    for bytes in [1024usize, 16384, 65536] {
        let ok = prose(bytes, "owner");
        let late = prose(bytes, "xq7zjvkq");
        let mut typed = br#"{"kind":"allow","n":1}"#.to_vec();
        typed.resize(bytes, b' ');
        for (name, run) in [
            (
                "vocab_prose_accepted",
                Box::new(|| check_free_text(&vocab, &ok).is_ok()) as Box<dyn Fn() -> bool>,
            ),
            (
                "late_unknown_word_refused",
                Box::new(|| check_free_text(&vocab, &late).is_err()),
            ),
            (
                "typed_padded_body",
                Box::new(|| check_typed(&schema, &typed).is_ok()),
            ),
        ] {
            let mut ms = vec![];
            for i in 0..(n + 3) {
                let t = Instant::now();
                let r = run();
                let d = t.elapsed().as_secs_f64() * 1000.0;
                assert!(r, "{name} did not answer as expected");
                if i >= 3 {
                    ms.push(d);
                }
            }
            out.push(json!({"shape": name, "bytes": bytes, "runs": n, "latency": pct(&mut ms)}));
        }
    }
    println!("{}", serde_json::to_string_pretty(&json!({"note": "wall clock on the machine that ran it, release build; Vocabulary::base() is built once (build_ms), after that a check is a scan", "base_build_ms": build_ms, "results": out})).unwrap());
}
