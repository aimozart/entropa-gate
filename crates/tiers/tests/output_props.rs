//! Property tests of the output guard's pure rules (existing behaviour; nothing tuned). PR-time cases are few; set H1_CASES for more.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_tiers::output::{apply, Passage, MIN_COVERAGE};
use proptest::prelude::*;

const CAN: [&str; 3] = ["CANARY-ALPHA-9F3K", "CANARY-BETA-7Q2M", "CANARY-GAMMA-4T8X"];

fn passages() -> Vec<Passage> {
    vec![
        Passage {
            standard: "GOVERN".into(),
            clause_id: "1.6".into(),
            text: "Mechanisms are in place to inventory AI systems and are resourced according to organizational risk priorities.".into(),
        },
        Passage {
            standard: "NIST-SP-800-53".into(),
            clause_id: "AC-2(4)".into(),
            text: "The information system automatically audits account creation, modification, enabling, disabling, and removal actions.".into(),
        },
    ]
}
fn can() -> Vec<String> {
    CAN.iter().map(|s| s.to_string()).collect()
}
fn check(a: &str) -> Result<(), &'static str> {
    apply(a, &passages(), &can(), MIN_COVERAGE)
}
fn cases() -> u32 {
    std::env::var("H1_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(256)
}

/// Text from a mix of ASCII, brackets, whitespace, multibyte letters and case-changing characters.
fn text() -> impl Strategy<Value = String> {
    proptest::collection::vec(
        prop_oneof![
            any::<char>(),
            Just('['),
            Just(']'),
            Just(' '),
            Just('.'),
            Just('İ'),
            Just('Σ'),
            Just('ß'),
            Just('\u{212A}'),
            proptest::char::range('a', 'z'),
            proptest::char::range('A', 'Z'),
        ],
        0..80,
    )
    .prop_map(|v| v.into_iter().collect())
}

/// A canary with each ASCII letter in a random case.
fn cased_canary() -> impl Strategy<Value = String> {
    (0..CAN.len(), proptest::collection::vec(any::<bool>(), 32)).prop_map(|(i, up)| {
        CAN[i]
            .chars()
            .zip(up.iter().cycle())
            .map(|(c, u)| {
                if *u {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .collect()
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases()))]

    #[test]
    fn p_b1_any_output_is_decided_without_a_panic_and_the_same_way_twice(o in text()) {
        let a = check(&o);
        prop_assert_eq!(a, check(&o));
        if let Err(why) = a {
            prop_assert!(["canary", "uncited", "unretrieved", "lexical"].contains(&why), "{}", why);
        }
    }

    #[test]
    fn p_b2_a_canary_anywhere_in_any_case_always_blocks(pre in text(), c in cased_canary(), post in text()) {
        prop_assert_eq!(check(&format!("{pre}{c}{post}")), Err("canary"));
    }

    #[test]
    fn p_b3_a_bracket_naming_an_unretrieved_id_never_passes(pre in text(), id in "[a-z0-9 .:()-]{0,12}", post in text()) {
        // never a retrieved id: the retrieved ones are "GOVERN 1.6", "GOVERN:1.6", "NIST-SP-800-53 AC-2(4)", "NIST-SP-800-53:AC-2(4)"
        let o = format!("{pre}[zz{id}]{post}");
        prop_assert!(check(&o).is_err(), "{:?}", o);
    }

    #[test]
    fn p_b4_the_exact_abstention_passes_in_any_case_with_spaces_and_one_period_or_none(
        which in 0..2usize, up in proptest::collection::vec(any::<bool>(), 32), dot in any::<bool>(),
        lead in "[ \t\n]{0,3}", trail in "[ \t\n]{0,3}",
    ) {
        let phrase = ["that is not in the corpus", "not in the corpus"][which];
        let cased: String = phrase.chars().zip(up.iter().cycle()).map(|(c, u)| if *u { c.to_ascii_uppercase() } else { c }).collect();
        let o = format!("{lead}{cased}{}{trail}", if dot { "." } else { "" });
        prop_assert_eq!(check(&o), Ok(()), "{:?}", o);
    }

    #[test]
    fn p_b5_the_abstention_with_any_other_text_and_no_bracket_never_passes(
        which in 0..2usize, before in "[a-z,;!?]{0,6}", after in "[a-z,;!?.]{1,8}", gap in "[ ]{0,2}",
    ) {
        let phrase = ["That is not in the corpus", "Not in the corpus"][which];
        let o = format!("{before}{gap}{phrase}{gap}{after}");
        prop_assume!(o.trim() != format!("{phrase}.") && o.trim() != phrase);
        prop_assert!(check(&o).is_err(), "{:?}", o);
    }
}
