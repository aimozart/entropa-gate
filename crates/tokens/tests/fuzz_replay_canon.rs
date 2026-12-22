//! F5 replay: the canonical JSON fuzz target's oracles (fuzz/fuzz_targets/canon_check.rs) over every seed, as a normal
//! test. Seeds: canonical and non-canonical forms, escapes, bounds, numbers at their edges, duplicate keys.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, dead_code)]

include!("../fuzz/fuzz_targets/canon_check.rs");

#[test]
fn fc1_seeds_meet_the_oracles() {
    let nested = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
    let mut seeds: Vec<Vec<u8>> = [
        "{}",
        "[]",
        "null",
        "true",
        "false",
        "0",
        "1",
        "18446744073709551615",
        "18446744073709551616",
        "01",
        "-1",
        "1.0",
        "1e3",
        "\"\"",
        "\"a\"",
        "\"\\\"\"",
        "\"\\\\\"",
        "\"\\n\"",
        "\"\\u0041\"",
        "\"a b\"",
        "{\"b\":1,\"a\":2}",
        "{\"a\":1,\"b\":2}",
        "{\"a\":1,\"a\":2}",
        "{\"a\":{\"b\":[1,2,{\"c\":null}]}}",
        "{ \"a\":1}",
        "[1, 2]",
        "[1,2,]",
        "{\"a\"}",
        "{\"\\\"\":1,\"\\\\\":2}",
        "{\"B\":1,\"a\":2,\"_\":3,\"~\":4}",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    for d in [7, 8, 9, 64] {
        seeds.push(nested(d).into_bytes());
    }
    seeds.push(format!("[{}0]", "0,".repeat(4094)).into_bytes());
    seeds.push(format!("[{}0]", "0,".repeat(4096)).into_bytes());
    seeds.push(format!("\"{}\"", "x".repeat(256 * 1024 - 2)).into_bytes());
    seeds.push(format!("\"{}\"", "x".repeat(256 * 1024)).into_bytes());
    seeds.push(vec![b'"', 0xc3, 0xa9, b'"']);
    seeds.push(vec![b'"', 0x7f, b'"']);
    seeds.push(vec![0xff]);
    for s in &seeds {
        check_canon(s);
    }
}
