//! Price family 3, clock times: a colon directly between two digits passes only inside a clock time: an hour of 1 or 2 digits (0 to 23) and
//! minutes of exactly 2 digits (00 to 59), optionally seconds of exactly 2 digits (00 to 59). Its digits count in the digit budget. Every
//! other digit-colon-digit shape (a ratio, 1234:56, 25:00) is refused; a colon before a space is an ordinary mark, as before.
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
    "Call at 10:30.",
    "Meet at 9:05 today.",
    "Start at 23:59.",
    "Stop at 0:00.",
    "Stop at 00:00.",
    "Meet at 07:45 please.",
    "At 12:00:30 sharp.",
    "Note: the call is at 4:15.",
    "Open from 9:00 to 17:30.",
];

const REFUSE: &[&str] = &[
    "At 24:00 now.",
    "At 25:00 now.",
    "At 10:60 now.",
    "At 10:7 now.",
    "At 10:300 now.",
    "At 1234:56 now.",
    "At 123:45 now.",
    "At 10:30:60 now.",
    "At 10:30:15:00 now.",
    "At 10:3a now.",
    "At 1:2 now.",
    "A 3:1 split.",
    "At 10::30 now.",
    "At 9:00 and 17:30 and 12:15 now.",
];

#[test]
fn k1_clock_times_pass() {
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
fn k2_every_other_digit_colon_shape_is_refused() {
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
fn k3_the_wired_path_agrees() {
    for t in ACCEPT {
        assert_eq!(decide_text(t).action(), Action::Allow, "{t}");
    }
    for t in REFUSE {
        assert_eq!(decide_text(t).action(), Action::Block, "{t}");
    }
}
