//! The issuer signs a narrower token only under a parent it issued itself: a parent another key signed, or whose signature is damaged,
//! is refused before anything is signed. Test keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_tokens::{issue_a, narrow_a, Claims, IssueError, Tier};

fn claims(id: u64) -> Claims {
    Claims {
        token_id: format!("{id:032x}"),
        subject: "agent-1".into(),
        tier: Tier::T2,
        corpora: vec!["a".repeat(64)],
        actions: vec!["call_model".into()],
        spend_cap: 1000,
        rate_cap: 10,
        not_before: 1_800_000_000,
        expiry: 1_800_000_600,
        audience: "node-1".into(),
        parent: None,
    }
}

#[test]
fn np1_a_child_is_signed_only_under_a_parent_of_the_same_issuer_with_a_right_signature() {
    let (issuer, stranger) = (Probe::spawn(), Probe::spawn());
    let parent = issue_a(&issuer, &claims(1)).unwrap();
    assert!(narrow_a(&issuer, &parent, &claims(2)).is_ok(), "control");

    let theirs = issue_a(&stranger, &claims(1)).unwrap();
    let r = narrow_a(&issuer, &theirs, &claims(2));
    assert_eq!(r, Err(IssueError::KeyMismatch), "a stranger's parent");

    let text = String::from_utf8(parent).unwrap();
    let at = text.find("\"sig\":\"").unwrap() + 7;
    // one letter of the signature; and a claim changed under the signature of the genuine one
    let other = if &text[at..=at] == "0" { "1" } else { "0" };
    let damaged = format!("{}{other}{}", &text[..at], &text[at + 1..]);
    let wider = text.replace("\"spend_cap\":1000", "\"spend_cap\":9000");
    assert_ne!(wider, text);
    for (what, bytes) in [("damaged", damaged), ("wider", wider)] {
        let r = narrow_a(&issuer, bytes.as_bytes(), &claims(2));
        assert_eq!(format!("{:?}", r.err()), "Some(BadSignature)", "{what}");
    }
}
