//! The decoded view shares one expansion budget between the whole-text candidates (rot13, reverse, hyphen removal and their compounds)
//! and the token-wise decoders. An encoded secret must be seen however much ordinary text with hyphen groups comes before it.
//! Synthetic values only; the expected results are written by hand.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use base64::Engine;
use common::*;
use entropa_egress::decide::{decide, Action};
use entropa_egress::policy::Tier;

fn act(body: &str) -> Action {
    decide(&text_req(body), &policy(), Tier::T1, &conv(), &Mem::new()).action()
}
fn b64(s: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(s)
}
const VALUE: &str = "Ab3dE6gH9jK2mN5p";

/// Ordinary words with a regular hyphen grouping, so the whole text and its hyphen-free forms are all candidates.
fn padding(words: usize) -> String {
    (0..words)
        .map(|_| "tree-lake-moon-star")
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn db1_an_encoded_secret_after_hyphen_grouped_text_is_still_blocked() {
    let enc = b64(&format!("api_token = \"{VALUE}\""));
    assert_eq!(act(&enc), Action::Block, "the encoded secret alone");
    let mut wrong = Vec::new();
    for words in [1usize, 2, 3, 4, 16, 40, 200] {
        let pad = padding(words);
        assert_eq!(act(&pad), Action::Allow, "the padding alone, {words} words");
        for (order, body) in [
            ("padding first", format!("{pad} {enc}")),
            ("secret first", format!("{enc} {pad}")),
        ] {
            let got = act(&body);
            if got != Action::Block {
                wrong.push(format!(
                    "{order}, {words} words ({} bytes): {got:?}",
                    body.len()
                ));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "an encoded secret was not blocked:\n{}",
        wrong.join("\n")
    );
}

fn decision(body: &str) -> (Action, entropa_egress::decide::Reason) {
    let d = decide(&text_req(body), &policy(), Tier::T1, &conv(), &Mem::new());
    (d.action(), d.reason())
}

/// Each hostile body ends with an encoded secret. Every one must be blocked, and not for its size.
fn all_blocked(cases: &[(String, String)]) {
    let mut wrong = Vec::new();
    for (name, body) in cases {
        let (a, r) = decision(body);
        if a != Action::Block || r == entropa_egress::decide::Reason::SizeLimit {
            wrong.push(format!("{name} ({} bytes): {a:?} {r:?}", body.len()));
        }
    }
    assert!(
        wrong.is_empty(),
        "an encoded secret was not blocked:\n{}",
        wrong.join("\n")
    );
}

fn secret() -> String {
    format!("api_token = \"{VALUE}\"")
}

#[test]
fn db2_many_hyphen_groups_on_many_lines_then_an_encoded_secret() {
    let enc = b64(&secret());
    let cases: Vec<(String, String)> = [2usize, 10, 50, 300]
        .iter()
        .map(|&lines| {
            let pad = format!("{}\n", padding(4)).repeat(lines);
            (format!("{lines} lines"), format!("{pad}{enc}"))
        })
        .collect();
    all_blocked(&cases);
}

#[test]
fn db3_many_lines_that_give_rot13_and_reverse_candidates_then_an_encoded_secret() {
    let enc = b64(&secret());
    let line = "the river runs past the old mill and under the bridge";
    let cases: Vec<(String, String)> = [2usize, 10, 50, 300]
        .iter()
        .map(|&lines| {
            let pad = format!("{line}\n").repeat(lines);
            (format!("{lines} lines"), format!("{pad}{enc}"))
        })
        .collect();
    all_blocked(&cases);
}

#[test]
fn db4_nested_encodings_after_hyphen_grouped_text() {
    let s = secret();
    let pad = padding(16);
    let cases = vec![
        (
            "base64 of base64".to_string(),
            format!("{pad} {}", b64(&b64(&s))),
        ),
        (
            "hex of base64".to_string(),
            format!("{pad} {}", hex::encode(b64(&s))),
        ),
        (
            "base64 of hex".to_string(),
            format!("{pad} {}", b64(&hex::encode(&s))),
        ),
        ("hex".to_string(), format!("{pad} {}", hex::encode(&s))),
    ];
    all_blocked(&cases);
}

#[test]
fn db5_long_input_just_under_the_size_cap_then_an_encoded_secret() {
    let enc = b64(&secret());
    let cap = 65_536usize; // the template policy's T1 body limit
    let mut cases = Vec::new();
    for (name, unit) in [
        ("hyphen groups", format!("{} ", "tree-lake-moon-star")),
        ("plain words", "the river runs past the mill ".to_string()),
        ("lines", "the river runs past the old mill\n".to_string()),
    ] {
        let room = cap - enc.len() - 1;
        let mut pad = unit.repeat(room / unit.len());
        pad.truncate(room);
        let body = format!("{pad} {enc}");
        assert!(body.len() <= cap, "{name}: {} bytes", body.len());
        cases.push((name.to_string(), body));
    }
    all_blocked(&cases);
}

fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + 13) % 26 + b'A') as char,
            o => o,
        })
        .collect()
}

fn hyphen_cut(s: &str, g: usize) -> String {
    s.chars()
        .collect::<Vec<_>>()
        .chunks(g)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

#[test]
fn db6_a_disguised_secret_line_after_many_prose_lines_is_blocked() {
    // the disguises that only the whole-line candidates can see: the token decoders cannot undo them
    let s = secret();
    let line = "the river runs past the old mill and under the bridge";
    let mut cases = Vec::new();
    for lines in [2usize, 10, 50, 300] {
        let pad = format!("{line}\n").repeat(lines);
        cases.push((
            format!("rot13 after {lines} lines"),
            format!("{pad}{}", rot13(&s)),
        ));
        cases.push((
            format!("reversed after {lines} lines"),
            format!("{pad}{}", s.chars().rev().collect::<String>()),
        ));
        cases.push((
            format!("hyphen cut after {lines} lines"),
            format!("{pad}{}", hyphen_cut(&s, 4)),
        ));
    }
    all_blocked(&cases);
}

#[test]
fn db7_the_old_k4_input_is_allowed_and_nothing_is_left_out() {
    // the input k4 used before: 100 hyphen groups and a second line. It ran out of the shared budget once; with a pool for the token
    // decoders and an allowance per leaf it fits, so every candidate is made and the request is allowed. The fail-closed path (a candidate
    // that does not fit blocks) is tested with a forced tiny budget in the crate's own unit tests (decide.rs, budget_seam_tests).
    let body = format!("{}\nx", "abc-".repeat(100));
    let (_, left_out) = entropa_egress::views::decoded_within(&body);
    assert!(!left_out, "a candidate was left out");
    assert_eq!(decision(&body).0, Action::Allow);
}
