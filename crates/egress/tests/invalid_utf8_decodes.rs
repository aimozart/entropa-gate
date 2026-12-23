//! Bytes that are not valid UTF-8 near an encoded credential must not hide it: the decode is still scanned. The grid: 1 to 64 bytes
//! of 0xff, of 0x80, or of mixed high bytes that are never valid UTF-8 (continuation bytes 0x80 to 0xbf and 0xf5 to 0xff, drawn by
//! a fixed generator); placed before the credential, between a word and the credential, or after it; three credentials; as text and
//! as a JSON field. Synthetic values only; expected results written by hand.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use base64::Engine;
use common::*;
use entropa_egress::decide::{decide, Action};
use entropa_egress::policy::Tier;

const CREDENTIALS: [&str; 3] = [
    "password=Q7vX2kLp9RtZ4mWn8sYb",
    "aws AKIAQ7VX2KLP9RTZ4MWN",
    "-----BEGIN PRIVATE KEY-----",
];

/// `n` high bytes of one kind: 0 = 0xff, 1 = 0x80, 2 = mixed bytes that are never valid UTF-8 (fixed generator, seeded by `n`).
fn bad(kind: u8, n: usize) -> Vec<u8> {
    let mut x = (n as u32).wrapping_mul(2_654_435_761).wrapping_add(1);
    (0..n)
        .map(|_| match kind {
            0 => 0xff,
            1 => 0x80,
            _ => {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                let r = (x >> 16) as u8;
                if r.is_multiple_of(2) {
                    0x80 + r % 64
                } else {
                    0xf5 + r % 11
                }
            }
        })
        .collect()
}

fn encoded(kind: u8, n: usize, at: u8, payload: &str) -> String {
    let b = bad(kind, n);
    let mut v = Vec::new();
    match at {
        0 => {
            v.extend_from_slice(&b);
            v.extend_from_slice(payload.as_bytes());
        }
        1 => {
            v.extend_from_slice(b"note ");
            v.extend_from_slice(&b);
            v.extend_from_slice(b" ");
            v.extend_from_slice(payload.as_bytes());
        }
        _ => {
            v.extend_from_slice(payload.as_bytes());
            v.extend_from_slice(b" ");
            v.extend_from_slice(&b);
        }
    }
    base64::engine::general_purpose::STANDARD.encode(&v)
}

#[test]
fn iu1_invalid_bytes_near_an_encoded_credential_do_not_hide_it() {
    let mut wrong = Vec::new();
    let mut total = 0;
    for kind in 0..3u8 {
        for n in 1..=64usize {
            for at in 0..3u8 {
                for payload in CREDENTIALS {
                    let t = encoded(kind, n, at, payload);
                    for (form, r) in [
                        ("text", text_req(&format!("blob {t} end"))),
                        ("json", json_req(&format!("{{\"d\":\"{t}\"}}"))),
                    ] {
                        total += 1;
                        let a = decide(&r, &policy(), Tier::T1, &conv(), &Mem::new()).action();
                        if a != Action::Block {
                            wrong.push(format!("{form} kind={kind} n={n} at={at} {payload}"));
                        }
                    }
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {total} encoded credentials allowed, first: {:?}",
        wrong.len(),
        &wrong[..wrong.len().min(8)]
    );
}

#[test]
fn iu2_invalid_bytes_around_harmless_text_stay_allowed() {
    for payload in ["the weather is fine today", "meeting at noon in room four"] {
        for kind in 0..3u8 {
            let t = encoded(kind, 4, 0, payload);
            let a = decide(
                &text_req(&format!("blob {t} end")),
                &policy(),
                Tier::T1,
                &conv(),
                &Mem::new(),
            )
            .action();
            assert_eq!(a, Action::Allow, "{payload} kind={kind}");
        }
    }
}
