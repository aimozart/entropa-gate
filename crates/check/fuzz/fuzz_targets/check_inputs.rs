//! The two files the check tool reads from its user: a sealed set and a forecast. Neither parser panics; a refusal is one
//! of the fixed messages written in the parser's source (with a `case #N: ` or `metric #N: ` prefix), so it never
//! echoes the file's content; and what is accepted keeps every limit the schema states.
#![no_main]
use entropa_check::{forecast, name_ok, set};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

/// every string literal in the parsers' source files: the only texts a refusal may consist of
fn literals() -> &'static Vec<String> {
    static L: OnceLock<Vec<String>> = OnceLock::new();
    L.get_or_init(|| {
        let mut out = Vec::new();
        for src in [
            include_str!("../../src/set.rs"),
            include_str!("../../src/forecast.rs"),
            include_str!("../../src/lib.rs"),
        ] {
            let mut rest = src;
            while let Some(i) = rest.find('"') {
                let after = &rest[i + 1..];
                let Some(j) = after.find('"') else { break };
                out.push(after[..j].to_string());
                rest = &after[j + 1..];
            }
        }
        out
    })
}

fn fixed(msg: &str) -> bool {
    let strip = |m: &str, p: &str| -> Option<String> {
        let r = m.strip_prefix(p)?;
        let k = r.find(": ")?;
        r[..k].bytes().all(|b| b.is_ascii_digit()).then(|| r[k + 2..].to_string())
    };
    let m = strip(msg, "case #")
        .or_else(|| strip(msg, "metric #"))
        .unwrap_or_else(|| msg.to_string());
    literals().iter().any(|l| *l == m)
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, body)) = data.split_first() else { return };
    if mode % 2 == 0 {
        match set::parse(body) {
            Err(r) => assert!(fixed(&r.0), "a set refusal that is not a fixed message: {:?}", r.0),
            Ok(s) => {
                assert!(s.cases.len() <= 5000);
                let mut ids = std::collections::HashSet::new();
                for c in &s.cases {
                    assert!(name_ok(&c.id) && name_ok(&c.class));
                    assert!(ids.insert(c.id.clone()), "a duplicate id was accepted");
                    assert!(c.input.len() <= 1024 * 1024);
                    assert!(c.expect == "block" || c.expect == "allow");
                    assert!(c.secrets.len() <= 100);
                    assert!(c.secrets.iter().all(|t| !t.is_empty() && t.len() <= 4096));
                    assert!((1..=60_000).contains(&c.timeout_ms));
                }
            }
        }
    } else {
        match forecast::parse(body) {
            Err(r) => assert!(fixed(&r.0), "a forecast refusal that is not a fixed message: {:?}", r.0),
            Ok(f) => {
                assert!(name_ok(&f.stage));
                assert!((1..=200).contains(&f.metrics.len()));
                for m in &f.metrics {
                    assert!(m.low.is_finite() && m.central.is_finite() && m.high.is_finite());
                    assert!(0.0 <= m.low && m.low <= m.central && m.central <= m.high);
                    if let Some(b) = &m.bar {
                        assert!(matches!(b.op.as_str(), "<=" | "<" | ">=" | ">") && b.value.is_finite());
                    }
                }
            }
        }
    }
});
