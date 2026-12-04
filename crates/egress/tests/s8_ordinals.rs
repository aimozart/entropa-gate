//! Price family 1, ordinals: a run of 1 to 4 digits directly followed by its own lower-case suffix (st, nd, rd, th; th after 11, 12 and 13)
//! is a word of free text, and its digits count in the digit budget like any number. Every other digits-and-letters mix stays refused.
//! Development data written from the rule.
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
    "The 1st payment is due.",
    "The 2nd invoice is late.",
    "Send the 3rd quote.",
    "The 4th plan is fine.",
    "On the 9th we pay.",
    "The 10th order.",
    "The 11th order.",
    "The 12th order.",
    "The 13th order.",
    "The 21st order.",
    "The 22nd order.",
    "The 23rd order.",
    "The 101st order.",
    "The 111th order.",
    "The 112th order.",
    "The 1000th order.",
    "Pay on the 1st, not the 15th.",
];

const REFUSE: &[&str] = &[
    "The 11st order.",
    "The 12nd order.",
    "The 13rd order.",
    "The 1th order.",
    "The 2th order.",
    "The 3th order.",
    "The 21th order.",
    "The 111st order.",
    "The 1ST order.",
    "The 1St order.",
    "The 01st order.",
    "The 12345th order.",
    "The 1stx order.",
    "The 1st2 order.",
    "The 1s order.",
    "The 1sts order.",
    "The 2nds order.",
    "The st1 order.",
    "The 1234th, 5678th and 9th orders.",
];

#[test]
fn o1_ordinals_with_their_own_suffix_pass() {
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
fn o2_every_other_digit_letter_mix_is_refused() {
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
fn o3_the_wired_path_agrees() {
    for t in ACCEPT {
        assert_eq!(decide_text(t).action(), Action::Allow, "{t}");
    }
    for t in REFUSE {
        assert_eq!(decide_text(t).action(), Action::Block, "{t}");
    }
}

#[test]
fn o4_ordinal_digits_count_in_the_budget() {
    // 1234th + 5678 = 8 digits (at the budget); one more digit is over it
    assert!(
        passes("The 1234th of 5678 rows."),
        "{}",
        why("The 1234th of 5678 rows.")
    );
    assert!(
        !passes("The 1234th of 5678 rows, 2nd run."),
        "{}",
        why("The 1234th of 5678 rows, 2nd run.")
    );
}
