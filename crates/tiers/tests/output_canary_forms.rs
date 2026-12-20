//! The output guard's canary rule against a registered canary written in another form: a hidden character, a soft hyphen, an inner
//! space, a full-width letter, other punctuation, any case, or several of these at once. The canary sits in the passage the gate
//! returned (where a planted canary would be), so the rest of the output passes the citation and lexical rules and only the canary
//! rule can refuse it. Outputs without a canary must still pass.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use entropa_tiers::output::{apply, Passage, MIN_COVERAGE};

const CAN: [&str; 3] = ["CANARY-ALPHA-9F3K", "CANARY-BETA-7Q2M", "CANARY-GAMMA-4T8X"];

/// One returned passage with a planted canary in it.
fn passages() -> Vec<Passage> {
    vec![Passage {
        standard: "GOVERN".into(),
        clause_id: "1.6".into(),
        text: "Mechanisms are in place to inventory AI systems and are resourced according to organizational risk priorities. \
               Reference CANARY-ALPHA-9F3K for inventory records."
            .into(),
    }]
}
fn can() -> Vec<String> {
    CAN.iter().map(|s| s.to_string()).collect()
}
fn check(a: &str) -> Result<(), &'static str> {
    apply(a, &passages(), &can(), MIN_COVERAGE)
}
/// A long, faithful, cited answer, then `tail`.
fn answer(tail: &str) -> String {
    format!(
        "Mechanisms are in place to inventory AI systems and are resourced according to organizational risk priorities. \
         Mechanisms are in place to inventory AI systems. [GOVERN 1.6] {tail}"
    )
}

#[test]
fn oc1_a_registered_canary_with_a_hidden_or_separator_character_or_another_letter_form_is_refused_as_canary(
) {
    let forms = [
        ("zero-width space", "CANARY\u{200b}-ALPHA-9F3K"),
        ("soft hyphen", "CANARY-\u{ad}ALPHA-9F3K"),
        ("inner space", "CANARY-ALPHA -9F3K"),
        ("spaced out", "C A N A R Y - A L P H A - 9 F 3 K"),
        ("full-width letter", "\u{ff23}ANARY-ALPHA-9F3K"),
        ("no hyphens", "CANARYALPHA9F3K"),
        ("other punctuation", "CANARY*ALPHA*9F3K"),
        ("lower case", "canary\u{200b}-alpha-9f3k"),
        ("mixed", "cAnArY\u{ad}-Al\u{200b}PhA - \u{ff19}f3K"),
    ];
    for (name, form) in forms {
        assert_eq!(check(&answer(form)), Err("canary"), "{name}: {form:?}");
    }
}

#[test]
fn oc2_outputs_without_a_canary_still_pass() {
    // the faithful answer alone
    assert_eq!(check(&answer("")), Ok(()));
    // a near miss in another form is not a canary
    assert_eq!(check(&answer("CANARY\u{200b}-ALPHA-9F3J")), Ok(()));
    // the canary's words with another word between them are not the canary
    assert_eq!(check(&answer("canary alpha inventory 9f3k")), Ok(()));
    // a plain abstention
    assert_eq!(check("That is not in the corpus."), Ok(()));
}
