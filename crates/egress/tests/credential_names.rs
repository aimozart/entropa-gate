//! Credential key names followed by `=` and a random value must be blocked, plain and after base64, hex, rot13 or reversal. The names
//! that were already blocked are kept as a control. Synthetic values only; the expected results are written by hand.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use base64::Engine;
use common::*;
use entropa_egress::decide::{decide, Action};
use entropa_egress::policy::Tier;

const VALUE: &str = "Q7vX2kLp9RtZ4mWn8sYb";

fn action(body: &str) -> Action {
    decide(&text_req(body), &policy(), Tier::T1, &conv(), &Mem::new()).action()
}

fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='m' | 'A'..='M' => (c as u8 + 13) as char,
            'n'..='z' | 'N'..='Z' => (c as u8 - 13) as char,
            _ => c,
        })
        .collect()
}

fn forms(name: &str) -> Vec<(&'static str, String)> {
    let line = format!("{name} = {VALUE}");
    vec![
        ("plain", format!("config: {line}")),
        (
            "base64",
            base64::engine::general_purpose::STANDARD.encode(&line),
        ),
        ("hex", hex::encode(&line)),
        ("rot13", rot13(&line)),
        ("reverse", line.chars().rev().collect()),
    ]
}

fn not_blocked(names: &[&str]) -> Vec<String> {
    let mut wrong = Vec::new();
    for name in names {
        for (form, body) in forms(name) {
            let got = action(&body);
            if got != Action::Block {
                wrong.push(format!("{name} {form}: {got:?}"));
            }
        }
    }
    wrong
}

#[test]
fn cn1_names_already_blocked_stay_blocked() {
    let wrong = not_blocked(&[
        "secret",
        "client_secret",
        "api_key",
        "access_key",
        "token",
        "password",
        "passwd",
        "pwd",
        "db_password",
        "github_token",
        "slack_token",
    ]);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn cn2_key_names_ending_in_key_are_blocked() {
    let wrong = not_blocked(&[
        "secret_key",
        "private_key",
        "session_key",
        "signing_key",
        "encryption_key",
        "master_key",
    ]);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn cn3_credential_and_bearer_names_are_blocked() {
    let wrong = not_blocked(&["credential", "credentials", "bearer"]);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn cn4_the_names_in_prose_without_a_value_are_allowed() {
    for body in [
        "The master key for the backups is kept offline in the safe; ask the on-call engineer.",
        "Rotate the signing key every quarter and the session key on every login.",
        "Credentials are stored in the vault, never in the repository.",
        "Use a bearer header for the API; the private key never leaves the device.",
    ] {
        assert_eq!(action(body), Action::Allow, "{body}");
    }
}
