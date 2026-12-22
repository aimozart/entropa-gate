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
