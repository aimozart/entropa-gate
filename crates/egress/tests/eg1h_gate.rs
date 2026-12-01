//! EG1h red tests (a stage record (not published), approved by the mentor with decisions D1-D7): a total digit budget, the hyphen-plus-digit rule, the ALL-CAPS rule, non-ASCII stays refused.
//! Expected answers come from the approved rules and hand counting, not from the module. Everything is synthetic; the non-ASCII checks are written as escapes.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_egress::allow::{check_free_text, check_typed, Kind, Reason, Schema, Vocabulary};
use proptest::prelude::*;

fn gate(t: &str) -> Result<(), Reason> {
    check_free_text(&Vocabulary::base(), t)
}
fn vocab_file(name: &str) -> String {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("vocab")
        .join(name);
    std::fs::read_to_string(&p)
        .unwrap_or_else(|_| panic!("the data file vocab/{name} does not exist yet"))
}
fn entries(name: &str) -> Vec<String> {
    vocab_file(name)
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

// ---- P1: a total digit budget of 8 per payload; words, punctuation and newlines do not reset it; the chain limit of 4 stays
#[test]
fn d1_twelve_digits_in_groups_of_four_split_by_words_are_refused() {
    assert_eq!(
        gate("1234 and 5678 and 9012"),
        Err(Reason::DigitBudget),
        "12 digits in all (round 7 family a)"
    );
}
#[test]
fn d2_exactly_eight_digits_pass_and_nine_do_not_however_they_are_split() {
    assert_eq!(gate("1234 and 5678"), Ok(()), "8 digits in all");
    assert_eq!(
        gate("1234 and 5678 and 9"),
        Err(Reason::DigitBudget),
        "9 digits in all"
    );
    assert_eq!(
        gate("12 and 34 and 56 and 78"),
        Ok(()),
        "8 digits in four groups"
    );
    assert_eq!(
        gate("12 and 34 and 56 and 78 and 9"),
        Err(Reason::DigitBudget),
        "9 digits in five groups"
    );
    assert_eq!(
        gate("1 2 3 4 5 6 7 8 9"),
        Err(Reason::DigitBudget),
        "nine single digits: the total budget is the only cross-token limit (EG1h step A)"
    );
}
#[test]
fn d3_punctuation_and_newlines_do_not_reset_the_budget() {
    assert_eq!(gate("1234 and 5678.\nthen 9012"), Err(Reason::DigitBudget));
    assert_eq!(
        gate("(1234) and\r\n\"5678\" and 9"),
        Err(Reason::DigitBudget)
    );
}
#[test]
fn d4_digits_inside_a_registered_token_do_not_count() {
    // five registered hyphen tokens carry ten digits in all: they are registered words of the vocabulary, not numbers
    assert_eq!(
        gate("a 24-hour 24-hour 24-hour 24-hour 24-hour trial"),
        Ok(())
    );
    // but a loose number next to them still counts toward its own budget
    assert_eq!(
        gate("1234 and 5678 and 24-hour"),
        Ok(()),
        "8 loose digits and a registered token"
    );
    assert_eq!(
        gate("1234 and 5678 and 24-hour and 9"),
        Err(Reason::DigitBudget)
    );
}
#[test]
fn d5_the_typed_channel_is_unaffected_by_the_free_text_budget() {
    let schema = Schema::new(vec![("digest", Kind::Hash)]);
    let h = "0123456789abcdef".repeat(4);
    assert_eq!(
        check_typed(&schema, format!("{{\"digest\":\"{h}\"}}").as_bytes()),
        Ok(()),
        "64 hex characters hold many digits and are a valid hash field"
    );
}
#[test]
fn d6_the_old_cases_still_hold() {
    assert_eq!(gate("in 2026 we saw 12 cases"), Ok(()), "6 digits");
    assert_eq!(
        gate("page 12345"),
        Err(Reason::DigitRun),
        "a single token of five digits is still refused (the per-token limit of four)"
    );
    assert_eq!(
        gate("on 2026-11-18 at 10:30"),
        Err(Reason::DigitBudget),
        "a date and a time are twelve digits in all: refused by the budget (the price named in the plan)"
    );
}

// ---- P2: a hyphen-joined run with a digit is refused unless the WHOLE run is registered
#[test]
fn h1_words_joined_by_hyphens_with_a_digit_tail_are_refused() {
    assert_eq!(
        gate("cat-dog-4821"),
        Err(Reason::UnknownWord),
        "round 7 family b"
    );
    assert_eq!(gate("4821-cat"), Err(Reason::UnknownWord));
    assert_eq!(gate("please-pay-later-77"), Err(Reason::UnknownWord));
    assert_eq!(gate("cat-4-dog"), Err(Reason::UnknownWord));
}
#[test]
fn h2_registered_digit_bearing_runs_pass_alone_in_a_sentence_and_in_capital_form() {
    for ok in [
        "a 3-day trial",
        "a 24-hour clock",
        "the 5-year plan",
        "covid-19",
        "Covid-19",
        "COVID-19",
        "a 30-day trial",
    ] {
        assert_eq!(gate(ok), Ok(()), "{ok}");
    }
}
#[test]
fn h3_a_registered_run_inside_a_longer_run_does_not_pass_and_unlisted_numbers_do_not() {
    assert_eq!(gate("3-day-cat"), Err(Reason::UnknownWord));
    assert_eq!(gate("cat-3-day"), Err(Reason::UnknownWord));
    assert_eq!(
        gate("a 6-year plan"),
        Err(Reason::UnknownWord),
        "6-year is not on the list"
    );
    assert_eq!(
        gate("a 2-day trial"),
        Err(Reason::UnknownWord),
        "2-day is not on the list"
    );
}
#[test]
fn h4_hyphenated_words_without_digits_are_unchanged() {
    assert_eq!(gate("state-of-the-art"), Ok(()));
    assert_eq!(gate("please-pay-later"), Ok(()));
}
#[test]
fn h5_the_registered_list_is_exactly_the_decided_one() {
    let mut want: Vec<&str> = "covid-19 24-hour 24-7 3-day 5-day 7-day 10-day 14-day 30-day 60-day 90-day 1-year 2-year 5-year 10-year 3-month 6-month 12-month 4-hour 8-hour 12-hour 1-click 3-step 5-step".split(' ').collect();
    want.sort_unstable();
    let mut got = entries("hyphen-digit.txt");
    got.sort_unstable();
    assert_eq!(got, want);
}

// ---- P3: ALL CAPS only for acronyms (registered) or at most three letters (and still a dictionary word)
#[test]
fn c1_an_all_caps_dictionary_word_over_three_letters_is_refused() {
    assert_eq!(
        gate("Please BEWARE of the dog"),
        Err(Reason::OddCase),
        "round 7 family c"
    );
    assert_eq!(gate("REPORT"), Err(Reason::OddCase));
    assert_eq!(gate("PLEASE PAY LATER"), Err(Reason::OddCase));
}
#[test]
fn c2_registered_acronyms_and_short_caps_pass() {
    assert_eq!(gate("the API and HTTP are fine"), Ok(()));
    assert_eq!(gate("HIPAA and NIST"), Ok(()));
    assert_eq!(
        gate("USE the DOG"),
        Ok(()),
        "three letters or fewer, dictionary words"
    );
    assert_eq!(gate("Report"), Ok(()));
    assert_eq!(gate("report"), Ok(()));
}
#[test]
fn c3_caps_that_are_neither_a_word_nor_an_acronym_stay_refused_and_odd_case_stays() {
    assert_eq!(
        gate("XQZ"),
        Err(Reason::UnknownWord),
        "three letters but not a word"
    );
    assert_eq!(
        gate("QXZV"),
        Err(Reason::OddCase),
        "four capitals, not registered"
    );
    assert_eq!(gate("rEport"), Err(Reason::OddCase));
    assert_eq!(
        gate("SaaS"),
        Err(Reason::OddCase),
        "mixed case acronyms are not registered"
    );
}
#[test]
fn c4_the_acronym_list_is_a_plain_closed_list_with_its_source_in_the_header() {
    let text = vocab_file("acronyms.txt");
    assert!(
        text.lines()
            .next()
            .is_some_and(|l| l.starts_with('#') && l.to_lowercase().contains("compiled")),
        "the header names the source"
    );
    let e = entries("acronyms.txt");
    assert!(
        (150..=400).contains(&e.len()),
        "about 200 entries, got {}",
        e.len()
    );
    assert!(
        e.iter()
            .all(|a| a.len() >= 2 && a.bytes().all(|b| b.is_ascii_uppercase())),
        "capital letters only"
    );
    let mut d = e.clone();
    d.sort_unstable();
    d.dedup();
    assert_eq!(d.len(), e.len(), "no duplicates");
    for must in [
        "API", "HTTP", "HTTPS", "JSON", "TLS", "SQL", "CPU", "GPU", "FIPS", "NIST", "HIPAA",
        "DORA", "GDPR", "SLA", "OKR", "KPI", "CRM", "ERP",
    ] {
        assert!(e.iter().any(|a| a == must), "{must} is on the decided list");
    }
}

// ---- non-ASCII stays refused (regression; escapes only)
#[test]
fn n1_non_ascii_text_stays_refused_whole() {
    let cases = [
        format!("caf{}", '\u{e9}'),
        format!("p{}ss word", '\u{430}'),
        format!("{}234", '\u{ff11}'),
        format!("the{}dog", '\u{200b}'),
        format!("the {}", '\u{43e}'),
    ];
    for c in cases {
        assert_eq!(gate(&c), Err(Reason::NonAscii), "{c:?}");
    }
}
#[test]
fn n2_a_plain_ascii_text_that_is_all_dictionary_words_is_not_a_look_alike_problem() {
    // round 7 correction: three of the twelve look-alike cases held no non-ASCII character at all; plain dictionary words pass, which is correct
    assert_eq!(gate("the dog and the cat"), Ok(()));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100_000))]
    #[test]
    fn p1_no_accepted_text_has_more_than_eight_digits(parts in proptest::collection::vec(prop_oneof![Just("and".to_string()), Just("the".to_string()), "[0-9]{1,4}", Just(".".to_string()), Just("\n".to_string()), Just(",".to_string()), Just("(".to_string()), Just(")".to_string())], 0..14), sep in prop_oneof![Just(" "), Just("  "), Just("\n")]) {
        let t = parts.join(sep);
        let digits = t.bytes().filter(u8::is_ascii_digit).count();
        if gate(&t).is_ok() {
            prop_assert!(digits <= 8, "accepted {t:?} with {digits} digits");
        }
    }
}

// ---- step A (mentor decision, 2026-11-18): the chain-across-marks rule is dropped; the per-token limit of 4 digits and the total budget of 8 are the only digit limits
#[test]
fn a1_dates_quantities_and_versions_of_at_most_eight_digits_pass() {
    for ok in [
        "on 2026-11-18",
        "the 2026/11/18 form is refused elsewhere but 2026.11.18 passes",
        "we shipped 1,250,000 units",
        "version 1.2.3.4",
        "version 10.20.30",
        "page 12 34 5",
        "between 10-20 items",
        "item 3 of 12",
    ] {
        let r = gate(ok);
        // the slash form is refused for its punctuation, nothing to do with digits
        assert!(
            r == Ok(()) || (ok.contains('/') && r == Err(Reason::BadPunctuation)),
            "{ok}: {r:?}"
        );
    }
    assert_eq!(
        gate("on 2026-11-18"),
        Ok(()),
        "an ISO date: 8 digits in three tokens"
    );
    assert_eq!(
        gate("we shipped 1,250,000 units"),
        Ok(()),
        "7 digits in three tokens"
    );
    assert_eq!(gate("March 3, 2026"), Ok(()), "5 digits");
}
#[test]
fn a2_nine_or_more_digits_in_any_shape_are_refused_by_the_budget() {
    let ssn = ["900", "-", "12", "-", "3456"].concat();
    assert_eq!(
        gate(&format!("page {ssn}")),
        Err(Reason::DigitBudget),
        "9 digits, dashed"
    );
    assert_eq!(
        gate("call (555) 123-4567"),
        Err(Reason::DigitBudget),
        "10 digits, phone shape"
    );
    assert_eq!(
        gate("card 4111 1111 1111 1111"),
        Err(Reason::DigitBudget),
        "16 digits in groups"
    );
    assert_eq!(gate("1234, 5678, 9"), Err(Reason::DigitBudget));
    assert_eq!(gate("page 12!345!6789"), Err(Reason::DigitBudget));
}
#[test]
fn a3_a_single_token_over_four_digits_is_still_refused_whatever_the_total() {
    assert_eq!(gate("page 12345"), Err(Reason::DigitRun));
    assert_eq!(
        gate("page 12345678"),
        Err(Reason::DigitRun),
        "eight digits in ONE token"
    );
    assert_eq!(
        gate("page 1234-5678"),
        Ok(()),
        "eight digits in two tokens fit the budget"
    );
}

// ---- step B (mentor decision, 2026-11-18): a dollar sign is allowed only immediately before a digit group; one mark at a time; its digits count in the budget; nothing else about refusals changes
#[test]
fn m1_a_dollar_sign_directly_before_digits_passes() {
    for ok in [
        "it costs $5",
        "$5 is the price",
        "pay $1,250,000 today",
        "total $3.50",
        "cost $20 and $30",
        "it is $1234",
        "(page) $12",
    ] {
        assert_eq!(gate(ok), Ok(()), "{ok}");
    }
}
#[test]
fn m2_the_dollar_sign_in_any_other_place_is_refused() {
    for bad in [
        "$abc",
        "cost $abc",
        "$$5",
        "cost $",
        "cost $.",
        "a$5",
        "5$",
        "$5$",
        "cost $ 5",
        "($5)",
        "cost $-5",
        "$,5",
        "word$ and",
        "the$5",
    ] {
        assert_eq!(gate(bad), Err(Reason::BadPunctuation), "{bad}");
    }
}
#[test]
fn m3_the_digits_after_a_dollar_sign_count_in_the_budget_and_the_token_limit() {
    assert_eq!(gate("$1234 and $5678"), Ok(()), "8 digits");
    assert_eq!(
        gate("$1234 and $5678 and $9"),
        Err(Reason::DigitBudget),
        "9 digits"
    );
    assert_eq!(
        gate("cost $12345"),
        Err(Reason::DigitRun),
        "five digits in one token"
    );
    assert_eq!(
        gate("cost $1,000,000,000"),
        Err(Reason::DigitBudget),
        "ten digits"
    );
}
#[test]
fn m4_no_other_refusal_changed() {
    // the other symbols stay refused exactly as before
    for bad in [
        "cost #5", "cost @5", "cost %5", "cost &5", "cost *5", "cost =5", "cost +5", "cost ~5",
        "cost ^5", "cost `5", "cost /5", "cost \\5", "cost |5", "cost <5", "cost {5}", "cost [5]",
        "cost _5",
    ] {
        assert_eq!(gate(bad), Err(Reason::BadPunctuation), "{bad}");
    }
    assert_eq!(gate("cost 5"), Ok(()));
}

// ---- mutation survivors of the first EG1h run, closed with tests
#[test]
fn s1_header_and_blank_lines_of_the_data_files_are_never_entries() {
    let v = Vocabulary::base();
    for f in ["acronyms.txt", "hyphen-digit.txt"] {
        let header = vocab_file(f).lines().next().unwrap().to_string();
        assert!(header.starts_with('#'), "{f} starts with a header line");
        assert!(
            !v.contains_acronym(&header),
            "{f} header must not be an acronym"
        );
        assert!(
            !v.contains_hyphen_digit_run(&header),
            "{f} header must not be a hyphen run"
        );
    }
    assert!(!v.contains_acronym(""));
    assert!(!v.contains_hyphen_digit_run(""));
}
#[test]
fn s2_the_builders_extend_the_vocabulary_and_never_replace_it() {
    let small = Vocabulary::from_words(&["the", "trial", "dog"]);
    assert_eq!(
        check_free_text(&small, "the 2-day trial"),
        Err(Reason::UnknownWord),
        "not registered yet"
    );
    let v = small.clone().with_hyphen_digit_runs(&["2-DAY"]);
    assert_eq!(
        check_free_text(&v, "the 2-day trial"),
        Ok(()),
        "registered, matched in lower case"
    );
    assert_eq!(check_free_text(&v, "the dog"), Ok(()), "the words survive");
    assert_eq!(check_free_text(&small, "QXZV"), Err(Reason::OddCase));
    let a = small.with_acronyms(&["qxzv"]);
    assert_eq!(
        check_free_text(&a, "QXZV the dog"),
        Ok(()),
        "registered acronyms are kept in capitals"
    );
    let base = Vocabulary::base()
        .with_acronyms(&["QXZV"])
        .with_hyphen_digit_runs(&["2-day"]);
    assert_eq!(
        check_free_text(&base, "QXZV and API"),
        Ok(()),
        "old and new acronyms"
    );
    assert_eq!(
        check_free_text(&base, "a 2-day and a 3-day trial"),
        Ok(()),
        "old and new hyphen runs"
    );
    assert_eq!(
        check_free_text(&base, "the dog"),
        Ok(()),
        "the base words survive"
    );
}
