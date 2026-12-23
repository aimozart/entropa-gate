//! An identity number is not judged on a text that was reversed or rot13-encoded at any step: on such a text, ordinary words and digit
//! groups make identity-number shapes by chance (" ok" reversed is "ko", and with hyphens removed "ko 297948b" has the shape of a UK
//! national insurance number). An identity number cut by hyphens is still judged, on the raw text and the hyphen-removal candidate. Synthetic values only; results written by hand.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_egress::decide::{decide, Action, Reason};
use entropa_egress::detect::{scan_kind, Det, DetectCfg, ViewKind};
use entropa_egress::policy::Tier;
use entropa_egress::views;

fn decision(body: &str) -> (Action, Reason) {
    let d = decide(&text_req(body), &policy(), Tier::T1, &conv(), &Mem::new());
    (d.action(), d.reason())
}

/// The generic bullet lines of the reproduction: a word, two to five groups of digits and hex letters joined by separators, then "ok".
fn generic_lines(n: usize) -> Vec<String> {
    let mut s: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut rnd = |m: u64| {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s % m
    };
    let words = [
        "build", "run", "step", "id", "page", "item", "ref", "job", "v", "rev", "ticket", "part",
    ];
    let seps = ["-", "-", "-", " ", ".", " - ", "_"];
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let mut l = format!("- {} ", words[rnd(words.len() as u64) as usize]);
        let groups = 2 + rnd(4);
        for g in 0..groups {
            if g > 0 {
                l.push_str(seps[rnd(seps.len() as u64) as usize]);
            }
            for _ in 0..1 + rnd(5) {
                if rnd(5) == 0 {
                    l.push((b'a' + rnd(6) as u8) as char);
                } else {
                    l.push((b'0' + rnd(10) as u8) as char);
                }
            }
        }
        l.push_str(" ok");
        out.push(l);
    }
    out
}

/// Whether the text, or a candidate made in one step without rot13 or reversal, holds an identity-number shape the detector accepts.
fn id_shape_without_reversal(line: &str) -> bool {
    let cfg = DetectCfg::default();
    let is_id = |hits: Vec<entropa_egress::detect::Hit>| {
        hits.iter().any(|h| matches!(h.det, Det::D5Id | Det::D5Dob))
    };
    if is_id(scan_kind(line, ViewKind::Raw, &cfg)) {
        return true;
    }
    views::decoded(line)
        .iter()
        .filter(|d| d.chain.len() == 1 && !matches!(d.chain[0], "rot13" | "reverse"))
        .any(|d| is_id(scan_kind(&d.text, ViewKind::Decoded, &cfg)))
}

#[test]
fn pi1_generic_lines_are_never_refused_as_an_identity_number_because_of_a_reversed_view() {
    // a refusal is accepted only when the line, or a one-step candidate that is not rot13 or reversed (the hyphen removal), holds the
    // shape: identity numbers keep being judged there by design. A refusal that only a reversed or rot13 text explains is wrong.
    let mut wrong = Vec::new();
    for l in generic_lines(20_000) {
        if decision(&l).1 == Reason::PersonalId && !id_shape_without_reversal(&l) {
            wrong.push(l);
        }
    }
    assert!(
        wrong.is_empty(),
        "{} generic lines refused as an identity number by a reversed view only, e.g. {:?}",
        wrong.len(),
        &wrong[..wrong.len().min(5)]
    );
}

#[test]
fn pi2_the_reproduction_in_a_long_bullet_list_is_allowed() {
    let mut body = String::new();
    while body.len() < 6000 {
        body.push_str("- the review of the draft is done and the notes are attached\n");
    }
    body.push_str("- ticket 848-f-054 b84 - 9792 ok\n- end of list\n");
    assert_eq!(decision(&body).0, Action::Allow);
}

#[test]
fn pi3_an_identity_number_cut_by_hyphens_in_odd_places_is_still_blocked() {
    // the hyphen-removal candidate gives the number back in its usual shape (three digits, two, four, joined by hyphens): that candidate keeps the identity checks
    for body in [
        "my ssn is 1-23-4-5-67-89 ok",
        "my ssn is 2-34-5-6-78-91 ok",
        "ssn 4-56-7-8-90-12 for the form",
    ] {
        assert_eq!(
            decision(body),
            (Action::Block, Reason::PersonalId),
            "{body}"
        );
    }
}
