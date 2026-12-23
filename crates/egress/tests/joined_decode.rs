//! An encoded credential cut into pieces across JSON string fields, an attachment, or the conversation tail and the body must be
//! refused, as the same credential written as it is and cut the same way already is. Clean text cut the same way, two unrelated clean
//! fields, and JSON with 1,000 clean string fields stay allowed. Synthetic values only; the expected results are written by hand.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_egress::decide::{decide, Action, Attachment, Conversation, Request};
use entropa_egress::policy::Tier;

const KV: &str = "password=Q7vX2kLp9RtZ4mWn8sYb";
const CLEAN: &str = "the river runs past the old mill";

fn b64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for ch in b.chunks(3) {
        let n = (u32::from(ch[0]) << 16)
            | (u32::from(*ch.get(1).unwrap_or(&0)) << 8)
            | u32::from(*ch.get(2).unwrap_or(&0));
        for i in 0..4 {
            s.push(if i <= ch.len() {
                A[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    s
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + 13) % 26 + b'A') as char,
            _ => c,
        })
        .collect()
}
/// `s` cut into `n` nearly equal pieces.
fn cut(s: &str, n: usize) -> Vec<String> {
    let step = s.len().div_ceil(n);
    s.as_bytes()
        .chunks(step)
        .map(|c| String::from_utf8(c.to_vec()).unwrap())
        .collect()
}
fn fields(parts: &[String]) -> Request {
    let body = parts
        .iter()
        .enumerate()
        .map(|(i, p)| format!(r#""f{i}":"{p}""#))
        .collect::<Vec<_>>()
        .join(",");
    json_req(&format!("{{{body}}}"))
}
fn act(r: &Request, c: &Conversation, tier: Tier) -> Action {
    decide(r, &policy(), tier, c, &Mem::new()).action()
}
fn encodings(s: &str) -> Vec<(&'static str, String)> {
    vec![
        ("base64", b64(s.as_bytes())),
        ("hex", hex(s.as_bytes())),
        ("rot13", rot13(s)),
    ]
}

#[test]
fn jd1_an_encoded_credential_cut_across_two_or_three_json_fields_is_refused() {
    let mut allowed = Vec::new();
    for (name, enc) in encodings(KV) {
        for n in [2, 3] {
            let parts = cut(&enc, n);
            // each piece alone must not be refused, or the case would prove nothing
            assert!(
                parts
                    .iter()
                    .all(|p| act(&fields(std::slice::from_ref(p)), &conv(), Tier::T1)
                        == Action::Allow),
                "{name}/{n}: a piece alone is refused"
            );
            if act(&fields(&parts), &conv(), Tier::T1) != Action::Block {
                allowed.push(format!("{name} in {n} fields"));
            }
        }
    }
    assert!(allowed.is_empty(), "allowed: {allowed:?}");
}

#[test]
fn jd2_an_encoded_credential_cut_between_the_tail_and_the_body_is_refused() {
    let mut allowed = Vec::new();
    for (name, enc) in encodings(KV) {
        let parts = cut(&enc, 2);
        let c = Conversation {
            tail: parts[0].clone(),
            ..conv()
        };
        if act(&text_req(&parts[1]), &c, Tier::T1) != Action::Block {
            allowed.push(format!("{name}: tail | text body"));
        }
        if act(&fields(&parts[1..]), &c, Tier::T1) != Action::Block {
            allowed.push(format!("{name}: tail | json field"));
        }
    }
    assert!(allowed.is_empty(), "allowed: {allowed:?}");
}

#[test]
fn jd3_an_encoded_credential_cut_between_a_field_and_an_attachment_is_refused() {
    let mut allowed = Vec::new();
    for (name, enc) in encodings(KV) {
        let parts = cut(&enc, 2);
        let mut r = fields(&parts[..1]);
        r.attachments = vec![Attachment {
            name: "notes.txt".into(),
            mime: "text/plain".into(),
            bytes: parts[1].clone().into_bytes(),
        }];
        if act(&r, &conv(), Tier::T2) != Action::Block {
            allowed.push(name);
        }
    }
    assert!(allowed.is_empty(), "allowed: {allowed:?}");
}

#[test]
fn jd4_clean_text_cut_the_same_ways_stays_allowed() {
    let mut refused = Vec::new();
    for (name, enc) in encodings(CLEAN) {
        for n in [2, 3] {
            if act(&fields(&cut(&enc, n)), &conv(), Tier::T1) != Action::Allow {
                refused.push(format!("{name} in {n} fields"));
            }
        }
        let parts = cut(&enc, 2);
        let c = Conversation {
            tail: parts[0].clone(),
            ..conv()
        };
        if act(&text_req(&parts[1]), &c, Tier::T1) != Action::Allow {
            refused.push(format!("{name}: tail | body"));
        }
    }
    let two = json_req(
        r#"{"greeting":"hello there, how are you","plan":"see you at the station at noon"}"#,
    );
    if act(&two, &conv(), Tier::T1) != Action::Allow {
        refused.push("two unrelated clean fields".into());
    }
    assert!(refused.is_empty(), "refused: {refused:?}");
}

#[test]
fn jd5_json_with_1000_clean_string_fields_stays_allowed() {
    let parts: Vec<String> = (0..1000)
        .map(|i| format!("item {i} is on the shelf by the door"))
        .collect();
    assert_eq!(act(&fields(&parts), &conv(), Tier::T2), Action::Allow);
}
