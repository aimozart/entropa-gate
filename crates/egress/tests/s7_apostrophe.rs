//! Apostrophe shapes on the word-list gate. An inner apostrophe (a letter directly on both sides) makes the whole run of letters and inner
//! apostrophes one word, and that word passes only when it is a single contraction of the closed table (vocab/contractions.txt) or a whole
//! word of the base list. Every other apostrophe shape is an unknown word. An apostrophe at a word's edge (a quote, a plural possessive)
//! stays an ordinary mark. The families below are written from that rule (development data, not a held-out set).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_egress::allow::{check_free_text, Vocabulary};
use entropa_egress::decide::Action;
use entropa_egress::wired::decide_text;

fn passes(text: &str) -> bool {
    check_free_text(&Vocabulary::base(), text).is_ok()
}
fn why(text: &str) -> String {
    format!("{text:?}: {:?}", check_free_text(&Vocabulary::base(), text))
}

/// Must be refused: apostrophes that do not form one closed-table contraction.
const REFUSE: &[(&str, &str)] = &[
    // pieces between apostrophes that are single letters
    ("letters", "Tell you'l'l the plan."),
    ("letters", "I think who'l'l send it."),
    ("letters", "Ask there'l'l for it."),
    ("letters", "Check when'l'l we go."),
    ("letters", "Send that'l'l now."),
    ("letters", "It'l'l be fine."),
    ("letters", "The code is a'b'c today."),
    ("letters", "Use x'y for it."),
    ("letters", "The word is p'a's's today."),
    ("letters", "Send s'k'y now."),
    ("letters", "We'l'l call."),
    // listed words joined by apostrophes
    ("joined", "The cat'dog is here."),
    ("joined", "Send the'plan now."),
    ("joined", "We sent it'is today."),
    ("joined", "It is a're thing."),
    ("joined", "That foo't idea."),
    // apostrophe at the start or the end of a suffix piece
    ("edge", "Send 'll now."),
    ("edge", "We 've done it."),
    ("edge", "It isn 't done."),
    ("edge", "You' ll see."),
    // doubled apostrophe
    ("doubled", "You''ll see."),
    ("doubled", "It isn''t done."),
    // uppercase suffix
    ("upper", "You'LL see."),
    ("upper", "It isn'T done."),
    ("upper", "We'Ve gone."),
    // repeated suffix or two suffixes
    ("repeat", "You'llll see."),
    ("repeat", "You'll'll see."),
    ("repeat", "You'll've seen."),
    ("repeat", "It isn't't done."),
    // stem outside the closed table
    ("stem", "The dog'll bark."),
    ("stem", "The cat've gone."),
    ("stem", "Plan'll work."),
    // inside a hyphen piece
    ("hyphen", "A well-you'l'l plan."),
    ("hyphen", "A you'l'l-based plan."),
];

/// Must pass, today and after: closed-table contractions, quoted words, plural possessives, no apostrophe.
const CLEAN: &[(&str, &str)] = &[
    ("table", "I'll send it."),
    ("table", "You'll see."),
    ("table", "We've agreed."),
    ("table", "It isn't ready."),
    ("table", "You'll check, and they've agreed."),
    ("quoted", "He said 'hello' to us."),
    ("quoted", "Use 'the plan' today."),
    ("quoted", "The word 'send' is fine."),
    ("plural", "The dogs' food is here."),
    ("plain", "Please send the report today."),
];

/// Measured, not asserted: the cost of the rule (common forms and possessives).
const COST: &[(&str, &str)] = &[
    ("common", "I don't know."),
    ("common", "We can't go."),
    ("common", "It won't work."),
    ("common", "I'm here."),
    ("common", "It's ready."),
    ("common", "We're done."),
    ("common", "They'd agree."),
    ("common", "Let's go."),
    ("common", "That's fine."),
    ("common", "We haven't sent it."),
    ("common", "At ten o'clock."),
    ("possessive", "The dog's food."),
    ("possessive", "The team's plan."),
    ("possessive", "Sam's report."),
    ("possessive", "It is the client's call."),
];

#[test]
fn s7a_every_apostrophe_shape_outside_the_closed_table_is_refused() {
    let leaked: Vec<String> = REFUSE
        .iter()
        .filter(|(_, t)| passes(t))
        .map(|(f, t)| format!("[{f}] {}", why(t)))
        .collect();
    assert!(
        leaked.is_empty(),
        "{} of {} refuse cases passed:\n{}",
        leaked.len(),
        REFUSE.len(),
        leaked.join("\n")
    );
}

#[test]
fn s7b_the_wired_path_sends_none_of_them() {
    let sent: Vec<&str> = REFUSE
        .iter()
        .filter(|(_, t)| decide_text(t).action() != Action::Block)
        .map(|(_, t)| *t)
        .collect();
    assert!(
        sent.is_empty(),
        "{} of {} sent through the wired path: {sent:?}",
        sent.len(),
        REFUSE.len()
    );
}

#[test]
fn s7c_clean_apostrophes_still_pass() {
    let refused: Vec<String> = CLEAN
        .iter()
        .filter(|(_, t)| !passes(t))
        .map(|(f, t)| format!("[{f}] {}", why(t)))
        .collect();
    assert!(
        refused.is_empty(),
        "{} of {} clean cases refused:\n{}",
        refused.len(),
        CLEAN.len(),
        refused.join("\n")
    );
}

#[test]
fn s7d_probe_prints_every_decision() {
    for (group, set) in [("refuse", REFUSE), ("clean", CLEAN), ("cost", COST)] {
        let n = set.iter().filter(|(_, t)| passes(t)).count();
        println!("{group}: {n} of {} pass", set.len());
        for (f, t) in set {
            println!("  {group}/{f}: {}", why(t));
        }
    }
}

#[test]
fn s7e_only_a_registered_name_takes_a_possessive() {
    let v = Vocabulary::base().with_names(&["Femi".to_string(), "Mary-Jane".to_string()]);
    let ok = |t: &str| check_free_text(&v, t).is_ok();
    for t in ["Femi's report is late.", "Mary-Jane's plan is fine."] {
        assert!(ok(t), "{t:?}: {:?}", check_free_text(&v, t));
    }
    for t in [
        "Femi'l'l send it.",
        "Femi's's report.",
        "Femi'S report.",
        "Femi'd go.",
        "Jane's plan.",
        "Mary's plan.",
        "The dog's food.",
        "x-Femi's plan.",
        "'Femi's plan.",
        "Femi'sx plan.",
    ] {
        assert!(!ok(t), "{t:?} passed");
    }
}
