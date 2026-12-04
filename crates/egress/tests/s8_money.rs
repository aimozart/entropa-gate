//! Price family 4, money and decimals: a dot or comma directly between two digits passes only inside an amount: 1 to 3 digits, then groups of
//! exactly 3 digits each after a comma, then optionally a dot and exactly 2 digits (4.99, 1,200, 1,200.00). Its digits count in the digit
//! budget. Every other digit-dot-digit or digit-comma-digit shape (12.505, 0.5, 1.2.3, 1,2,3) is refused; a dot or comma before a space is an
//! ordinary mark, as before. Development data written from the rule.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_egress::allow::{check_free_text, Vocabulary};
use entropa_egress::decide::Action;
use entropa_egress::wired::decide_text;

fn why(text: &str) -> String {
    format!("{text:?}: {:?}", check_free_text(&Vocabulary::base(), text))
}
fn passes(text: &str) -> bool {
    check_free_text(&Vocabulary::base(), text).is_ok()
}

const ACCEPT: &[&str] = &[
    "It costs $4.99 today.",
    "Pay $12.50 now.",
    "Pay $1,200 now.",
    "Pay $1,200.00 now.",
    "It is 4.99 dollars.",
    "Pay $0.50 now.",
    "Pay $250 now.",
    "Pay $1,234,567 in all.",
    "It costs $5, not $6.",
    "Pay $10. Then stop.",
];

const REFUSE: &[&str] = &[
    "Pay $12.505 now.",
    "Pay $0.5 now.",
    "Pay $1,20 now.",
    "Pay $12,00.00 now.",
    "Pay $1,2000 now.",
    "Pay $1.2.3 now.",
    "Use version 1.2.3 now.",
    "Pick 1,2,3 now.",
    "It is 3.5 hours.",
    "Pay $1,200.5 now.",
    "Pay $1.20a now.",
    "Pay $1,,200 now.",
    "Pay $1..20 now.",
    "Pay $1234,567 now.",
];

#[test]
fn m1_amounts_pass() {
    let refused: Vec<String> = ACCEPT
        .iter()
        .filter(|t| !passes(t))
        .map(|t| why(t))
        .collect();
    assert!(
        refused.is_empty(),
        "{} of {} refused:\n{}",
        refused.len(),
        ACCEPT.len(),
        refused.join("\n")
    );
}

#[test]
fn m2_every_other_digit_dot_or_comma_shape_is_refused() {
    let passed: Vec<String> = REFUSE
        .iter()
        .filter(|t| passes(t))
        .map(|t| why(t))
        .collect();
    assert!(
        passed.is_empty(),
        "{} of {} passed:\n{}",
        passed.len(),
        REFUSE.len(),
        passed.join("\n")
    );
}

#[test]
fn m3_the_wired_path_agrees() {
    for t in ACCEPT {
        assert_eq!(decide_text(t).action(), Action::Allow, "{t}");
    }
    for t in REFUSE {
        assert_eq!(decide_text(t).action(), Action::Block, "{t}");
    }
}
