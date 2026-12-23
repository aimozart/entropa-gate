//! Properties of the decoded view's budget on generated text: no candidate is ever left out (so the fail-closed block is never
//! reached), the bytes made stay within the token pool plus each leaf's allowance, and no request is refused for its budget (the
//! request's own cap must never be lower than what its views may spend). vp0 is the first text these properties found refused.
//! `EG1_CASES` overrides the case count (default 2,000 for texts up to 8 KiB, a tenth of that for texts near the 64 KiB cap).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use base64::Engine;
use common::*;
use entropa_egress::decide::{decide, Action, Reason};
use entropa_egress::policy::Tier;
use entropa_egress::views::{decoded_within, leaf_allowance, view_bound};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

fn cases() -> u32 {
    std::env::var("EG1_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2_000)
}
fn runner(seed: u64, cases: u32) -> TestRunner {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&seed.to_le_bytes());
    TestRunner::new_with_rng(
        Config {
            cases: cases.max(1),
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &b),
    )
}

/// One piece of text: words, digit and hex groups, hyphen runs, encodings of words, long single-character runs, non-ASCII text.
fn piece() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-z]{1,12}( [a-z]{1,12}){0,8}",
        "[0-9a-f]{1,6}([-._ ][0-9a-f]{1,6}){1,6}",
        "-{1,40}",
        "([a-z]{1,4}-){1,30}[a-z]{1,4}",
        "[A-Za-z0-9+/]{4,200}={0,2}",
        "[a-z ]{4,60}".prop_map(|s| base64::engine::general_purpose::STANDARD.encode(s)),
        "[a-z ]{4,60}".prop_map(hex::encode),
        (
            prop::sample::select(vec!['a', '0', 'f', 'A', '-', ' ', '=']),
            1usize..3000
        )
            .prop_map(|(c, n)| c.to_string().repeat(n)),
        "[\u{e0}-\u{ff}\u{4e00}-\u{4e20}]{1,20}",
        Just("api_token = \"Ab3dE6gH9jK2mN5p\"".to_string()),
    ]
}

fn text(max: usize) -> impl Strategy<Value = String> {
    prop::collection::vec(
        (
            piece(),
            prop::sample::select(vec![" ", "\n", "", "\n\n", " - "]),
        ),
        1..80,
    )
    .prop_map(move |parts| {
        let mut s = String::new();
        for (p, sep) in parts {
            if s.len() + p.len() + sep.len() > max {
                break;
            }
            s.push_str(&p);
            s.push_str(sep);
        }
        s
    })
}

/// The leaves the decoded view gives an allowance to: each line of 12 characters or more, and the whole text.
fn leaf_bytes(raw: &str) -> usize {
    raw.len()
        + raw
            .lines()
            .filter(|l| l.chars().count() >= 12)
            .map(str::len)
            .sum::<usize>()
}

fn check(raw: &str) -> Result<(), TestCaseError> {
    let (all, left_out) = decoded_within(raw);
    prop_assert!(
        !left_out,
        "a candidate was left out for budget on a {}-byte text",
        raw.len()
    );
    let made: usize = all.iter().map(|d| d.text.len()).sum();
    let bound = raw.len() * 4 + 1024 + leaf_allowance(leaf_bytes(raw));
    prop_assert!(made <= bound, "{made} bytes made, bound {bound}");
    let d = decide(&text_req(raw), &policy(), Tier::T1, &conv(), &Mem::new());
    prop_assert_ne!(d.reason(), Reason::BudgetExceeded);
    Ok(())
}

#[test]
fn vp1_texts_up_to_8_kib_never_run_out_of_their_budget() {
    runner(0x7631, cases())
        .run(&text(8 * 1024), |raw| check(&raw))
        .unwrap();
}

#[test]
fn vp2_texts_near_the_64_kib_cap_never_run_out_of_their_budget() {
    runner(0x7632, cases() / 10)
        .run(&text(64 * 1024), |raw| check(&raw))
        .unwrap();
}

#[test]
fn vp0_a_harmless_text_of_runs_is_not_refused_for_its_budget() {
    // found by vp1: the views make every candidate within their pool and allowances, and the request's cap was lower than that
    let raw = format!(
        "{} {} - a0a0a-0aa-0_aaaa_a-a {}\nAA+0 20206161 ",
        "-".repeat(36),
        "f".repeat(788),
        "a".repeat(2501)
    );
    assert_eq!(raw.len(), 3365);
    check(&raw).unwrap();
}

#[test]
fn vp3_the_decoded_view_never_makes_more_than_its_bound_and_the_bound_is_at_most_52n_plus_1024() {
    // the request's cap is built from view_bound, so this is what keeps the two from drifting apart: whatever the shape of the text
    // up to the 64 KiB cap, the view makes no more than view_bound, and view_bound itself is at most 52 times the text plus 1,024
    runner(0x7633, cases() / 10)
        .run(&text(64 * 1024), |raw| {
            let (all, left_out) = decoded_within(&raw);
            let made: usize = all.iter().map(|d| d.text.len()).sum();
            let bound = view_bound(&raw);
            prop_assert!(!left_out);
            prop_assert!(made <= bound, "{made} made, view bound {bound}");
            prop_assert!(
                bound <= raw.len() * 52 + 1024,
                "view bound {bound} for {} bytes",
                raw.len()
            );
            Ok(())
        })
        .unwrap();
    for n in [0usize, 1, 11, 12, 1024, 4096, 65_536] {
        for raw in [
            "a".repeat(n),
            "ab cd\n".repeat(n / 6 + 1)[..n].to_string(),
            "abcdefghijklm\n".repeat(n / 14 + 1)[..n].to_string(),
        ] {
            assert!(view_bound(&raw) <= raw.len() * 52 + 1024, "{n}");
        }
    }
}

#[test]
fn vp4_bytes_that_are_not_utf8_never_hide_an_encoded_credential() {
    // a run of high bytes that are never valid UTF-8, before, between or after an encoded credential, in generated text: always blocked
    let creds = [
        "password=Q7vX2kLp9RtZ4mWn8sYb",
        "aws AKIAQ7VX2KLP9RTZ4MWN",
        "-----BEGIN PRIVATE KEY-----",
    ];
    let bad = prop::collection::vec(prop_oneof![0x80u8..=0xbf, 0xf5u8..=0xff], 1..=64);
    runner(0x7634, cases() / 10)
        .run(
            &(text(2 * 1024), bad, 0usize..3, 0usize..3, any::<bool>()),
            |(around, bad, at, c, json)| {
                let mut v = Vec::new();
                let p = creds[c].as_bytes();
                match at {
                    0 => {
                        v.extend_from_slice(&bad);
                        v.extend_from_slice(p);
                    }
                    1 => {
                        v.extend_from_slice(b"note ");
                        v.extend_from_slice(&bad);
                        v.push(b' ');
                        v.extend_from_slice(p);
                    }
                    _ => {
                        v.extend_from_slice(p);
                        v.push(b' ');
                        v.extend_from_slice(&bad);
                    }
                }
                let t = base64::engine::general_purpose::STANDARD.encode(&v);
                let r = if json {
                    json_req(&serde_json::json!({ "a": around, "d": t }).to_string())
                } else {
                    text_req(&format!("{around} {t} end"))
                };
                let a = decide(&r, &policy(), Tier::T1, &conv(), &Mem::new()).action();
                prop_assert_eq!(a, Action::Block, "{} at={} json={}", creds[c], at, json);
                Ok(())
            },
        )
        .unwrap();
}
