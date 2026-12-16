//! F7 replay: the gate fuzz target's oracles (fuzz/fuzz_targets/gate_check.rs) over every seed, as a normal test.
//! Seeds: the pinned node requests, request size edges, config files at and past every limit, and the seed licence
//! as issued, reshaped, and with one byte changed across its length.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, dead_code)]

include!("../fuzz/fuzz_targets/gate_check.rs");

fn tagged(tag: u8, b: &[u8]) -> Vec<u8> {
    [&[tag][..], b].concat()
}

#[test]
fn fg1_record_requests_meet_the_oracles() {
    let pins = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/pins/nodecore.json"
    ))
    .unwrap();
    let mut reqs: Vec<String> = Vec::new();
    fn strings(v: &serde_json::Value, out: &mut Vec<String>) {
        match v {
            serde_json::Value::String(s) if s.starts_with('{') => out.push(s.clone()),
            serde_json::Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
            serde_json::Value::Object(o) => o.values().for_each(|x| strings(x, out)),
            _ => {}
        }
    }
    strings(&serde_json::from_str(&pins).unwrap(), &mut reqs);
    let dec = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"run-1","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;
    reqs.push(dec.to_string());
    let cap = entropa_gate::node::MAX_REQUEST_BYTES;
    for n in [cap - 1, cap, cap + 1] {
        let pad = n.saturating_sub(dec.len() - 1);
        reqs.push(dec.replacen("\"q\"", &format!("\"{}\"", "q".repeat(pad)), 1));
    }
    reqs.push(dec.replace("gemini-3.8-flash", &"m".repeat(65)));
    reqs.push(dec.replace("\"input_tokens\":1", "\"input_tokens\":9007199254740992"));
    for r in &reqs {
        check_gate(&tagged(0, r.as_bytes()));
    }
}

#[test]
fn fg2_config_files_meet_the_oracles() {
    let many = |n: usize, item: &str| format!("[{}]", vec![format!("\"{item}\""); n].join(","));
    let configs = [
        "org_name = \"Example\"".to_string(),
        format!("org_name = \"{}\"", "a".repeat(80)),
        format!("org_name = \"{}\"", "a".repeat(81)),
        "org_name = \"\"".into(),
        "org_name = \"a\\u0007b\"".into(),
        "org_name = 1".into(),
        "org_name = \"a\"\norg_name = \"b\"".into(),
        "org_name = \"a\"\nextra = 1".into(),
        format!(
            "org_name = \"a\"\nwitnesses = {}",
            many(16, "https://w.example")
        ),
        format!(
            "org_name = \"a\"\nwitnesses = {}",
            many(17, "https://w.example")
        ),
        "org_name = \"a\"\nwitnesses = [\"http://w.example\"]".into(),
        "org_name = \"a\"\nwitnesses = [\"https://\"]".into(),
        "org_name = \"a\"\nwitnesses = [\"https://a b\"]".into(),
        "org_name = \"a\"\naccent_color = \"#ABCDEF\"".into(),
        "org_name = \"a\"\naccent_color = \"#abcdeg\"".into(),
        "org_name = \"a\"\naccent_color = \"#\u{e9}bcde\"".into(),
        format!("org_name = \"a\"\ntiers = {}", many(8, "t")),
        format!("org_name = \"a\"\ntiers = {}", many(9, "t")),
        format!("org_name = \"a\"\nlogo_file = \"{}\"", "l".repeat(300)),
        format!("org_name = \"a\"\nlogo_file = \"{}\"", "l".repeat(301)),
        format!("org_name = \"{}\"", "x".repeat(17 * 1024)),
        "[org_name]\nx = 1".into(),
        format!("org_name = \"a\"\n{} = 1", "k".repeat(500)),
        String::new(),
    ];
    for c in &configs {
        check_gate(&tagged(1, c.as_bytes()));
    }
}

#[test]
fn fg3_the_seed_licence_is_accepted_and_nothing_else_is() {
    let (k, seed) = licence_world();
    assert!(
        check(seed, &k.pubkey_hex(), &licence_policy()).is_ok(),
        "the seed licence is refused"
    );
    let text = String::from_utf8(seed.clone()).unwrap();
    for b in [
        seed.clone(),
        format!(" {text}").into_bytes(),
        format!("{text}\n").into_bytes(),
        text.replace(",\"", ", \"").into_bytes(),
        seed[..seed.len() - 1].to_vec(),
        Vec::new(),
    ] {
        check_gate(&tagged(2, &b));
    }
    for i in 0..seed.len() {
        check_licence(&[], Some((i, (i as u8).wrapping_mul(37))));
    }
}
