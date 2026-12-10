//! Price family 2, slash digit groups: a slash is accepted only inside a closed digit shape — a fraction or short date of two groups of 1 or
//! 2 digits (1/2, 3/4, 12/05), or a date of three groups: 1 or 2 digits, 1 or 2 digits, then 2 or 4 digits (5/12/26, 12/05/2026). Its
//! digits count in the digit budget. Every other slash (word/word, 1234/5678, a doubled or trailing slash) stays refused.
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
    "Pay 1/2 now.",
    "The rate is 3/4 of the price.",
    "It is due 12/05 this year.",
    "Ship on 5/12/26 please.",
    "Ship on 12/05/2026.",
    "Pay 1/3 now and 2/3 later.",
    "The price fell (1/4) today.",
];

const REFUSE: &[&str] = &[
    "Code 1234/5678 now.",
    "Code 123/45 now.",
    "The plan and/or the price.",
    "Use a/b today.",
    "Pay 1/a now.",
    "Pay a/1 now.",
    "Pay 1//2 now.",
    "Pay 1/2/ now.",
    "Pay /12 now.",
    "Pay 12/ now.",
    "Ship on 12/05/20260.",
    "Ship on 12/05/202.",
    "Ship on 1/2/3/4 now.",
    "Ship on 12-05/2026.",
    "Pay 1/2nd now.",
    "Ship 12/05/2026 and 1/2.",
];

#[test]
fn s1_closed_slash_shapes_pass() {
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
fn s2_every_other_slash_is_refused() {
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
fn s3_the_wired_path_agrees() {
    for t in ACCEPT {
        assert_eq!(decide_text(t).action(), Action::Allow, "{t}");
    }
    for t in REFUSE {
        assert_eq!(decide_text(t).action(), Action::Block, "{t}");
    }
}
