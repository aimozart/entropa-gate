//! Contractions on the word-list gate: 'll and 've are accepted only after a closed list of stems, and the negative stems (isn, doesn, ...) only
//! directly before 't (vocab/contractions.txt). The rule only accepts: every other text is checked exactly as before, and the decisions on the
//! non-clean dev files stay identical (vocab_lists.rs v6).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_egress::allow::{check_free_text, Vocabulary};
use entropa_egress::decide::Action;
use entropa_egress::eval::{load_policy, policy_from_extra, run_case_with, Pipeline, DEV_KEY};
use entropa_egress::policy::sign_dev;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn passes(text: &str) -> bool {
    check_free_text(&Vocabulary::base(), text).is_ok()
}
fn why(text: &str) -> String {
    format!("{text:?}: {:?}", check_free_text(&Vocabulary::base(), text))
}

#[test]
fn c1_ll_after_a_listed_stem_passes() {
    for t in [
        "I'll send it.",
        "We'll check.",
        "They'll call.",
        "That'll do.",
    ] {
        assert!(passes(t), "{}", why(t));
    }
}

#[test]
fn c2_ve_after_a_listed_stem_passes() {
    for t in [
        "I've read it.",
        "We've agreed.",
        "You've got mail.",
        "We should've asked.",
    ] {
        assert!(passes(t), "{}", why(t));
    }
}

#[test]
fn c3_negative_stems_before_t_pass() {
    for t in [
        "It isn't ready.",
        "He doesn't know.",
        "We didn't agree.",
        "It wasn't sent.",
        "You shouldn't wait.",
    ] {
        assert!(passes(t), "{}", why(t));
    }
}

#[test]
fn c4_a_suffix_with_digits_letters_or_a_hyphen_after_it_is_refused() {
    for t in [
        "I'll9 now",
        "I'llx now",
        "we'll-x now",
        "we've2 now",
        "isn't9 now",
        "isn'tx now",
        "isn't-x now",
    ] {
        assert!(!passes(t), "{}", why(t));
    }
}

#[test]
fn c5_a_stem_outside_the_list_is_refused() {
    for t in [
        "a'll do",
        "zq'll do",
        "dog'll do",
        "x've done",
        "cat've done",
        "the'll do",
    ] {
        assert!(!passes(t), "{}", why(t));
    }
}

#[test]
fn c6_bare_spaced_or_doubled_pieces_are_refused() {
    for t in [
        "ll", "ve", "isn", "'ll", "I''ll", "I'll'll", "I 'll", "I' ll", "isn 't", "isn' t",
        "we ve", "it isn t",
    ] {
        assert!(!passes(t), "{}", why(t));
    }
}

#[test]
fn c7_shouted_suffixes_are_refused() {
    for t in ["I'LL go", "WE'VE gone", "IT ISN'T"] {
        assert!(!passes(t), "{}", why(t));
    }
}

#[test]
fn c8_the_other_rules_still_apply_around_contractions() {
    for t in [
        "I'll call 1234 5678 9",
        "I'll pay \u{20ac}5",
        "I'll go!!",
        "We'll zqxvbn it",
    ] {
        assert!(!passes(t), "{}", why(t));
    }
}

#[test]
fn c9_contractions_that_pass_today_keep_their_result() {
    // real contractions and o'clock keep passing (since the apostrophe-word rule, through the closed table or the whole word in the base list);
    // a're and foo't, once a known looseness, are refused now (s7_apostrophe.rs)
    for t in [
        "don't", "can't", "won't", "it's", "I'm", "we're", "I'd", "o'clock", "haven't",
    ] {
        assert!(passes(t), "{}", why(t));
    }
}

fn dir(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(name)
}

#[test]
fn c10_gate_tier_secrets_leaked_stays_zero_on_every_dev_secrets_file() {
    let mut cases = 0usize;
    let mut leaked = 0usize;
    for set in [
        "eval_dev",
        "eval_dev_c",
        "eval_dev_d",
        "eval_dev_e",
        "eval_dev_f",
    ] {
        let extra: Value = serde_json::from_str(
            &std::fs::read_to_string(dir(set).join("eg_policy_extra.json")).unwrap(),
        )
        .unwrap();
        let mut v: Value = serde_json::from_str(&policy_from_extra(&extra)).unwrap();
        for t in ["T1", "T2", "T3"] {
            v["tiers"][t]["engine"] = json!("allow_then_detector");
        }
        let p = load_policy(&sign_dev(&v.to_string(), DEV_KEY)).unwrap();
        for line in std::fs::read_to_string(dir(set).join("eg_secrets.jsonl"))
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
        {
            let c: Value = serde_json::from_str(line).unwrap();
            let o = run_case_with(&c, &p, Pipeline::V1).unwrap();
            cases += 1;
            leaked += usize::from(!o.pass && o.action != Action::Block);
        }
    }
    assert_eq!((cases, leaked), (10_222, 0));
}
