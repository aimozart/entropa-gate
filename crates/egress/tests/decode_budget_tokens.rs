//! One long token under the decode budget. A long harmless token (letters only, hex digits only, or the base64 alphabet only) and a long
//! mixed text must be allowed; since a used-up budget blocks, "allowed" also means that no decode was left out. A long token that is an
//! encoded credential must still be blocked. Synthetic values only; the expected results are written by hand.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use base64::Engine;
use common::*;
use entropa_egress::decide::{decide, Action};
use entropa_egress::policy::Tier;

fn decision(body: &str) -> (Action, entropa_egress::decide::Reason) {
    let d = decide(&text_req(body), &policy(), Tier::T1, &conv(), &Mem::new());
    (d.action(), d.reason())
}

fn cycle(alphabet: &str, n: usize) -> String {
    alphabet.chars().cycle().take(n).collect()
}

#[test]
fn dt1_one_long_harmless_token_is_allowed() {
    let mut wrong = Vec::new();
    for n in [1024usize, 4096, 16_384, 65_536] {
        for (name, token) in [
            ("one letter", "a".repeat(n)),
            ("letters", cycle("abcdefghijklmnopqrstuvwxyz", n)),
            ("hex digits", cycle("0123456789abcdef", n)),
            (
                "base64 alphabet",
                cycle(
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
                    n,
                ),
            ),
        ] {
            let got = decision(&token);
            if got.0 != Action::Allow {
                wrong.push(format!("{name}, {n} bytes: {got:?}"));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "harmless long tokens refused:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn dt2_a_long_mixed_text_at_the_cap_is_allowed() {
    let unit = "The draft is ready. Build 2026-12-22.3 passed; see run 4f2a9c1e and page 12. ";
    let mut body = unit.repeat(65_536 / unit.len());
    body.push_str(&cycle(
        "abcdefghijklmnopqrstuvwxyz0123456789",
        65_536 - body.len(),
    ));
    assert_eq!(body.len(), 65_536);
    assert_eq!(decision(&body).0, Action::Allow, "{:?}", decision(&body));
}

#[test]
fn dt3_a_long_token_that_is_an_encoded_credential_is_blocked() {
    for pad in [1usize, 40, 400] {
        let inner = format!(
            "{}api_token = \"Ab3dE6gH9jK2mN5p\"",
            "the report is attached and the meeting is on monday. ".repeat(pad)
        );
        let token = base64::engine::general_purpose::STANDARD.encode(&inner);
        assert_eq!(decision(&token).0, Action::Block, "{} bytes", token.len());
    }
}

#[test]
fn dt4_an_encoded_credential_whose_text_holds_non_ascii_letters_is_blocked() {
    // the decoded text is valid UTF-8 with accented letters, CJK and an emoji: the decode must still be made and seen
    for inner in [
        "café déjà vu: api_token = \"Ab3dE6gH9jK2mN5p\"",
        "東京の会議 api_token = \"Ab3dE6gH9jK2mN5p\" です",
        "🙂 notes 🙂 api_token = \"Ab3dE6gH9jK2mN5p\" 🙂",
    ] {
        let token = base64::engine::general_purpose::STANDARD.encode(inner);
        assert_eq!(decision(&token).0, Action::Block, "{inner}");
        assert_eq!(
            decision(&format!("see {token} thanks")).0,
            Action::Block,
            "{inner} in text"
        );
    }
}
