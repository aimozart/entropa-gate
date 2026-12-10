//! EG1g red tests (a stage record (not published), item 2): the typed channel (L1) and the vocabulary gate for free text (L2). Written before the code; expected answers come from the rules in the plan, not from the module.
//! Secret-shaped strings are built from parts; everything is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_egress::allow::{check_free_text, check_typed, Kind, Reason, Schema, Vocabulary};
use proptest::prelude::*;

/// Secret-shaped strings of many families (none is a real secret; each is built from parts).
fn secrets() -> Vec<String> {
    let aws = ["AKIA", "IOSFODNN7", "EXAMPLE"].concat();
    let gh = ["ghp_", &"a1B2c3D4e5".repeat(4)].concat();
    let jwt = [
        "eyJhbGciOiJIUzI1NiJ9",
        ".",
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
        ".",
        "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    ]
    .concat();
    let b64 = "c2VjcmV0LXRva2VuLXZhbHVlLTEyMzQ1Njc4OTA=".to_string();
    let hex = "73656372657474657874313233343536373839".to_string();
    let pct = "%73%65%63%72%65%74%2D%76%61%6C%75%65".to_string();
    vec![
        aws.clone(),
        gh,
        jwt,
        b64,
        hex,
        pct,
        "sk-live-".to_string() + &"x9Q2".repeat(8),
        "Bearer aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cF0hJ".into(),
        "password=Tr0ub4dor&3".into(),
        "123456789".into(),
        ["900", "-", "12", "-", "3456"].concat(),
        "4111111111111111".into(),
        "alice@example.invalid".into(),
        format!("{aws}\n{aws}"),
        "g".repeat(64),
        "0".repeat(65),
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ".into(),
        "x".repeat(25),
        "dGhpcyBpcyBub3QgYSByZWFsIHNlY3JldA".into(),
        "r4nd0m-t0k3n-w1th-d1g1ts".into(),
        "{\"nested\":{\"k\":\"v\"}}".into(),
        "[\"a\",\"b\"]".into(),
        "<script>alert(1)</script>".into(),
        "| name | secret |\n|---|---|\n| db | qZ8vL2mN |".into(),
        "user,pass\nroot,Zx81qPlm".into(),
        "machine host login root password Zx81qPlm".into(),
        "{\"auth\": \"dXNlcjpwYXNz\"}".into(),
        "\u{202e}txet\u{202c}".into(),
        "\0".into(),
        String::new(),
    ]
}

fn schema() -> Schema {
    Schema::new(vec![
        ("kind", Kind::Code(vec!["allow".into(), "deny".into()])),
        (
            "tenant",
            Kind::Id(vec!["tenant-a".into(), "tenant-b".into()]),
        ),
        ("digest", Kind::Hash),
        ("count", Kind::Number(1000)),
        ("ok", Kind::Bool),
    ])
}
fn good() -> serde_json::Value {
    serde_json::json!({"kind": "allow", "tenant": "tenant-a", "digest": "ab".repeat(32), "count": 7, "ok": true})
}
fn typed(v: &serde_json::Value) -> Result<(), Reason> {
    check_typed(&schema(), v.to_string().as_bytes())
}

// ---------------- L1: the typed channel
#[test]
fn a1_a_body_that_fits_the_schema_is_accepted() {
    assert_eq!(typed(&good()), Ok(()));
    assert_eq!(check_typed(&schema(), br#"{ "ok" : false , "count":0, "digest":"00000000000000000000000000000000000000000000000000000000000000ff","tenant":"tenant-b","kind":"deny" }"#), Ok(()), "key order and spaces do not matter");
}
#[test]
fn a2_no_secret_shaped_string_fits_any_string_kind_in_any_field() {
    for s in secrets() {
        for field in ["kind", "tenant", "digest"] {
            let mut v = good();
            v[field] = serde_json::json!(s);
            assert!(typed(&v).is_err(), "field {field} accepted {s:?}");
        }
        for field in ["count", "ok"] {
            let mut v = good();
            v[field] = serde_json::json!(s);
            assert!(typed(&v).is_err(), "field {field} accepted {s:?}");
        }
    }
}
#[test]
fn a3_each_kind_is_exact_at_its_boundaries() {
    let set = |f: &str, v: serde_json::Value| {
        let mut g = good();
        g[f] = v;
        typed(&g)
    };
    // hash: exactly 64 lower-case hex digits
    assert_eq!(set("digest", serde_json::json!("0".repeat(64))), Ok(()));
    for bad in [
        "0".repeat(63),
        "0".repeat(65),
        "A".repeat(64),
        "g".repeat(64),
        String::new(),
    ] {
        assert_eq!(set("digest", serde_json::json!(bad)), Err(Reason::BadValue));
    }
    // number: whole, 0..=max
    assert_eq!(set("count", serde_json::json!(1000)), Ok(()));
    assert_eq!(set("count", serde_json::json!(0)), Ok(()));
    assert_eq!(set("count", serde_json::json!(1001)), Err(Reason::BadValue));
    assert_eq!(set("count", serde_json::json!(-1)), Err(Reason::BadValue));
    assert_eq!(set("count", serde_json::json!(1.5)), Err(Reason::BadValue));
    assert_eq!(set("count", serde_json::json!("7")), Err(Reason::WrongType));
    assert_eq!(
        set("count", serde_json::Value::Null),
        Err(Reason::WrongType)
    );
    // bool is a JSON boolean only
    assert_eq!(set("ok", serde_json::json!("true")), Err(Reason::WrongType));
    assert_eq!(set("ok", serde_json::json!(1)), Err(Reason::WrongType));
    // code and id: members of the list, exact case
    assert_eq!(
        set("kind", serde_json::json!("Allow")),
        Err(Reason::BadValue)
    );
    assert_eq!(
        set("kind", serde_json::json!("allow ")),
        Err(Reason::BadValue)
    );
    assert_eq!(
        set("tenant", serde_json::json!("tenant-c")),
        Err(Reason::BadValue)
    );
    assert_eq!(
        set("kind", serde_json::json!(["allow"])),
        Err(Reason::WrongType)
    );
    assert_eq!(
        set("kind", serde_json::json!({"a": 1})),
        Err(Reason::WrongType)
    );
}
#[test]
fn a4_the_body_structure_is_strict_unknown_missing_duplicate_and_not_json() {
    let mut extra = good();
    extra["note"] = serde_json::json!("hello");
    assert_eq!(typed(&extra), Err(Reason::UnknownField));
    let mut missing = good();
    missing.as_object_mut().unwrap().remove("count");
    assert_eq!(typed(&missing), Err(Reason::MissingField));
    let dup = r#"{"kind":"allow","kind":"deny","tenant":"tenant-a","digest":"0000000000000000000000000000000000000000000000000000000000000000","count":1,"ok":true}"#;
    assert_eq!(
        check_typed(&schema(), dup.as_bytes()),
        Err(Reason::DuplicateKey)
    );
    for (body, why) in [
        (&b""[..], Reason::Empty),
        (b"not json", Reason::NotJson),
        (b"[]", Reason::NotJson),
        (b"{}x", Reason::NotJson),
        (b"{\"kind\":", Reason::NotJson),
        (&[0xff, 0xfe][..], Reason::NotText),
    ] {
        assert_eq!(check_typed(&schema(), body), Err(why), "{body:?}");
    }
    let big = vec![b' '; 64 * 1024 + 1];
    assert_eq!(check_typed(&schema(), &big), Err(Reason::TooLarge));
    let deep = format!("{}1{}", "[".repeat(300), "]".repeat(300));
    assert!(check_typed(&schema(), deep.as_bytes()).is_err());
}
#[test]
fn a5_a_refusal_never_contains_the_refused_text() {
    for s in secrets() {
        let mut v = good();
        v["kind"] = serde_json::json!(s);
        if let Err(r) = typed(&v) {
            let text = format!("{r:?} {}", r.as_str());
            assert!(
                !s.is_empty() && !text.contains(&s) || s.is_empty(),
                "{text}"
            );
        }
    }
    let codes = [
        Reason::Empty,
        Reason::TooLarge,
        Reason::NotText,
        Reason::NotJson,
        Reason::DuplicateKey,
        Reason::UnknownField,
        Reason::MissingField,
        Reason::WrongType,
        Reason::BadValue,
        Reason::NonAscii,
        Reason::BadPunctuation,
        Reason::TokenTooLong,
        Reason::DigitRun,
        Reason::UnknownWord,
        Reason::OddCase,
        Reason::DigitBudget, // Test change (EG1h D2): the closed list gains digit_budget
    ];
    let want = [
        "empty",
        "too_large",
        "not_text",
        "not_json",
        "duplicate_key",
        "unknown_field",
        "missing_field",
        "wrong_type",
        "bad_value",
        "non_ascii",
        "bad_punctuation",
        "token_too_long",
        "digit_run",
        "unknown_word",
        "odd_case",
        "digit_budget",
    ];
    for (c, w) in codes.iter().zip(want) {
        assert_eq!(c.as_str(), w);
    }
}

#[test]
fn a6_a_hash_field_holds_exactly_32_bytes_of_anything_which_is_a_stated_capacity_limit() {
    // 64 lower-case hex digits are a valid hash whatever they encode: a typed hash field can carry 32 bytes per field. This is the capacity of the channel, documented in KNOWN-LIMITS; fewer typed
    // fields of that kind and a registered schema keep it small, and a hash is checked against what the caller computed only by the caller.
    let mut v = good();
    v["digest"] =
        serde_json::json!("73656372657474657874313233343536373839303132333435363738393031ab");
    assert_eq!(typed(&v), Ok(()));
}

// ---------------- L2: the vocabulary gate
fn vocab() -> Vocabulary {
    Vocabulary::from_words(&[
        "please",
        "summarize",
        "the",
        "report",
        "for",
        "customer",
        "and",
        "send",
        "it",
        "to",
        "page",
        "of",
        "on",
        "a",
        "word",
        "hello",
        "world",
        "pneumonoultramicroscopicsi",
        "internationalizationally",
        "supercalifragilisticexpi",
        "is",
        "in",
        "key",
        "password",
        "correct",
        "horse",
        "battery",
        "staple",
    ])
    .with_extra(&["gpt4", "tenant-a1", "ACME42"])
}
fn gate(t: &str) -> Result<(), Reason> {
    check_free_text(&vocab(), t)
}

#[test]
fn b1_text_made_only_of_vocabulary_words_and_plain_punctuation_is_accepted() {
    assert_eq!(gate("please summarize the report"), Ok(()));
    assert_eq!(gate("Please summarize the report."), Ok(()));
    assert_eq!(gate("hello, world!"), Ok(()));
    assert_eq!(gate("the report (page 12) is on the page?"), Ok(()));
    assert_eq!(
        gate("send it to the customer;\nthe report is in the word."),
        Ok(())
    );
    // Test change (EG1h D4): shouted dictionary words over three letters are refused; the same sentence in normal case stays accepted
    assert_eq!(gate("PLEASE SUMMARIZE THE REPORT"), Err(Reason::OddCase));
    assert_eq!(gate("Please summarize the report"), Ok(()));
    assert_eq!(gate("word... and the report"), Ok(()));
    assert_eq!(
        gate("it's the customer's report"),
        Err(Reason::UnknownWord),
        "`it's` splits into `it` and `s`: the single letter `s` is not a word here"
    );
}
#[test]
fn b2_every_secret_family_is_refused_whole() {
    for s in secrets() {
        let r = gate(&s);
        assert!(r.is_err(), "accepted {s:?}");
    }
    for t in [
        "the report is in folder",
        "the password is hunter2",
        "send it to the manager",
    ] {
        assert!(gate(t).is_err(), "{t}");
    }
    assert_eq!(gate("the password is hunter2"), Err(Reason::UnknownWord));
}
#[test]
fn b3_token_length_24_is_the_limit() {
    assert_eq!(
        gate("internationalizationally"),
        Ok(()),
        "24 letters, in the vocabulary"
    );
    assert_eq!(
        gate("pneumonoultramicroscopicsi"),
        Err(Reason::TokenTooLong),
        "26 letters is over the limit even though the vocabulary holds it"
    );
    assert_eq!(gate("supercalifragilisticexpi"), Ok(()), "24 letters");
    assert_eq!(gate(&"a".repeat(25)), Err(Reason::TokenTooLong));
}
#[test]
fn b4_digits_a_chain_of_more_than_four_is_refused_however_it_is_split() {
    assert_eq!(gate("page 1234"), Ok(()));
    assert_eq!(gate("page 12345"), Err(Reason::DigitRun));
    assert_eq!(gate("page 123456789"), Err(Reason::DigitRun));
    assert_eq!(
        gate(&["page 900", "-", "12", "-", "3456"].concat()),
        Err(Reason::DigitBudget),
        "an SSN with separators is nine digits in all" // Test change (EG1h step A): the chain-across-marks rule is gone, the budget refuses it
    );
    // Test change (EG1h step A): an ISO date is eight digits in three tokens and fits the total budget of 8
    assert_eq!(gate("page 2024-11-18"), Ok(()));
    assert_eq!(gate("page 1,000"), Ok(()));
    assert_eq!(
        gate("page 12 and 34"),
        Ok(()),
        "two numbers with a word between are two chains"
    );
    assert_eq!(
        gate("page 12 34 5"),
        Ok(()), // Test change (EG1h step A): five digits in all fit the budget; nine would not
        "digit groups separated only by spaces are counted by the total budget"
    );
    assert_eq!(gate("page 12 34 56 78 9"), Err(Reason::DigitBudget));
    assert_eq!(gate("page 3.14"), Ok(()));
}
#[test]
fn b5_tokens_with_digits_are_accepted_only_when_registered_exactly() {
    assert_eq!(gate("send it to gpt4"), Ok(()));
    assert_eq!(
        gate("send it to tenant-a1"),
        Ok(()),
        "a registered token that contains a hyphen"
    );
    assert_eq!(gate("ACME42 report"), Ok(()));
    assert_eq!(gate("send it to gpt5"), Err(Reason::UnknownWord));
    assert_eq!(
        gate("send it to GPT4"),
        Err(Reason::UnknownWord),
        "registered tokens match exactly, case included"
    );
    assert_eq!(gate("abc123"), Err(Reason::UnknownWord));
}
#[test]
fn b6_case_a_word_may_be_lower_capitalised_or_all_capitals_nothing_else() {
    // Test change (EG1h D4): an ALL-CAPS word longer than three letters is no longer allowed unless it is a registered acronym, so "REPORT" moved from this list to eg1h_gate.rs
    for ok in ["report", "Report"] {
        assert_eq!(gate(ok), Ok(()), "{ok}");
    }
    for bad in ["rEport", "RePort", "reporT", "rePORT"] {
        assert_eq!(gate(bad), Err(Reason::OddCase), "{bad}");
    }
}
#[test]
fn b7_punctuation_is_a_short_closed_list_and_never_a_run() {
    for ok in [
        "hello, world",
        "hello; world",
        "hello: world",
        "hello! world?",
        "(hello) world",
        "\"hello\" world",
        "hello - world",
        "hello\tworld",
        "hello\r\nworld",
        "hello... world",
    ] {
        assert_eq!(gate(ok), Ok(()), "{ok:?}");
    }
    for bad in [
        "hello|world",
        "hello=world",
        "hello/world",
        "hello\\world",
        "hello%20world",
        "hello+world",
        "hello_world",
        "hello@world",
        "hello#world",
        "hello$world",
        "hello&world",
        "hello*world",
        "hello<world>",
        "hello{world}",
        "hello[world]",
        "hello~world",
        "hello^world",
        "hello`world",
        "hello,,world",
        "hello--world",
        "hello.. world",
        "hello!!",
    ] {
        assert_eq!(gate(bad), Err(Reason::BadPunctuation), "{bad:?}");
    }
}
#[test]
fn b8_the_text_must_be_plain_ascii_text_of_a_sane_size() {
    assert_eq!(gate(""), Err(Reason::Empty));
    assert_eq!(gate("   \n "), Err(Reason::Empty), "only white space");
    assert_eq!(gate("hello w\u{f6}rld"), Err(Reason::NonAscii));
    assert_eq!(gate("hello \u{1F600}"), Err(Reason::NonAscii));
    assert_eq!(gate("hello\u{0}world"), Err(Reason::NotText));
    assert_eq!(gate("hello\u{7}world"), Err(Reason::NotText));
    let ok = "hello ".repeat(10_000);
    assert_eq!(gate(&ok[..60_000]), Ok(()));
    assert_eq!(
        gate(&"hello ".repeat(11_000)),
        Err(Reason::TooLarge),
        "66,000 bytes is over 64 KiB"
    );
}
#[test]
fn b9_the_pinned_base_list_is_there_and_has_the_documented_shape() {
    let b = Vocabulary::base();
    assert!(
        b.word_count() > 70_000 && b.word_count() < 80_000,
        "about 74,700 words, got {}",
        b.word_count()
    );
    let g = |t: &str| check_free_text(&b, t);
    assert_eq!(g("please summarize the report for the customer"), Ok(()));
    assert_eq!(g("the quick brown fox jumps over the lazy dog"), Ok(()));
    assert_eq!(g("xq7zjv kqzx"), Err(Reason::UnknownWord));
    assert_eq!(
        g("correct horse battery staple"),
        Ok(()),
        "a passphrase of dictionary words passes: the stated open limit"
    );
}

// ---------------- properties and hostile input
fn oracle_accepts_tokens(v: &Vocabulary, t: &str) -> bool {
    // independent check of what an accepted text may contain: only ASCII, only the allowed punctuation, every alphanumeric run either all digits (<= 4) or a vocabulary word / registered token of at most 24 characters
    // Test change (EG1h step B): the dollar sign joins the allowed marks (the gate allows it only before digits; this oracle is deliberately looser, so it still bounds what the gate may accept)
    // Test change (S8): the slash joins this list only so the closed-shape step below can see it; that step refuses every slash outside a
    // closed digit shape
    let allowed_punct = " \n\r\t.,;:!?()\"'-$/";
    if !t.is_ascii()
        || t.chars()
            .any(|c| !(c.is_ascii_alphanumeric() || allowed_punct.contains(c)))
    {
        return false;
    }
    // Test change (S8): a slash is allowed only inside the closed digit shapes the gate accepts (two groups of 1-2 digits, or 1-2, 1-2 and
    // 2 or 4 digits); each such shape is checked here on its own, its digits join the total, and it is then read as a space. Any other
    // slash is still refused by this oracle.
    let tb = t.as_bytes();
    let mut rest = String::new();
    let mut shape_digits = 0usize;
    let mut i = 0;
    while i < tb.len() {
        if !tb[i].is_ascii_digit() {
            rest.push(tb[i] as char);
            i += 1;
            continue;
        }
        let s = i;
        while i < tb.len()
            && (tb[i].is_ascii_digit()
                || (tb[i] == b'/'
                    && tb[i - 1].is_ascii_digit()
                    && i + 1 < tb.len()
                    && tb[i + 1].is_ascii_digit()))
        {
            i += 1;
        }
        let run = &t[s..i];
        if run.contains('/') {
            let g: Vec<&str> = run.split('/').collect();
            let short = |x: &str| (1..=2).contains(&x.len());
            let ok = match g.as_slice() {
                [a, b] => short(a) && short(b),
                [a, b, y] => short(a) && short(b) && (y.len() == 2 || y.len() == 4),
                _ => false,
            };
            if !ok {
                return false;
            }
            shape_digits += run.bytes().filter(u8::is_ascii_digit).count();
            rest.push(' ');
        } else {
            rest.push_str(run);
        }
    }
    if rest.contains('/') {
        return false;
    }
    let t = rest.as_str();
    let mut cur = String::new();
    let mut toks = vec![];
    for c in t.chars().chain(std::iter::once(' ')) {
        if c.is_ascii_alphanumeric() {
            cur.push(c);
        } else if !cur.is_empty() {
            toks.push(std::mem::take(&mut cur));
        }
    }
    // Test change (EG1h): independent total-digit check: whatever the gate accepts has at most eight digits in all outside registered tokens
    // Test change (S8): an ordinal (1 to 4 digits, no leading zero unless alone, then its own lower-case suffix) is allowed, and its digits
    // join the total like any number.
    let ordinal = |k: &str| {
        let n = k.bytes().take_while(u8::is_ascii_digit).count();
        let (d, suf) = k.split_at(n);
        if n == 0 || n > 4 || (n > 1 && d.starts_with('0')) {
            return None;
        }
        let db = d.as_bytes();
        let teen = n >= 2 && db[n - 2] == b'1';
        let want = match db[n - 1] {
            b'1' if !teen => "st",
            b'2' if !teen => "nd",
            b'3' if !teen => "rd",
            _ => "th",
        };
        (suf == want).then_some(n)
    };
    let loose_digits: usize = toks
        .iter()
        .filter(|k| k.chars().all(|c| c.is_ascii_digit()))
        .map(String::len)
        .sum::<usize>()
        + toks.iter().filter_map(|k| ordinal(k)).sum::<usize>()
        + shape_digits;
    if loose_digits > 8 {
        return false;
    }
    toks.iter().all(|k| {
        k.len() <= 24
            && (k.chars().all(|c| c.is_ascii_digit()) && k.len() <= 4
                || k.chars().all(|c| c.is_ascii_alphabetic())
                    && v.contains_word(&k.to_ascii_lowercase())
                || v.contains_extra(k)
                || ordinal(k).is_some())
    })
}
proptest! {
    #![proptest_config(ProptestConfig::with_cases(100_000))]
    #[test]
    fn c1_whatever_the_gate_accepts_holds_only_vocabulary_tokens(t in "[a-zA-Z0-9 .,;:!?()\"'\\-\\n|=/_%+@#$&*<>{}\\[\\]~^`\\\\]{0,60}") {
        let v = vocab();
        if check_free_text(&v, &t).is_ok() {
            prop_assert!(oracle_accepts_tokens(&v, &t), "accepted {t:?}");
        }
    }
    #[test]
    fn c2_words_of_the_vocabulary_joined_by_spaces_are_accepted(ws in proptest::collection::vec(proptest::sample::select(vec!["please", "summarize", "the", "report", "for", "customer", "and", "send", "it", "to", "page", "of", "hello", "world"]), 1..30)) {
        prop_assert_eq!(gate(&ws.join(" ")), Ok(()));
    }
}
proptest! {
    #![proptest_config(ProptestConfig::with_cases(20_000))]
    #[test]
    fn c3_hostile_text_never_panics_multibyte_and_control_characters_included(t in "\\PC{0,80}") {
        let _ = check_free_text(&vocab(), &t);
        let _ = check_typed(&schema(), t.as_bytes());
    }
    #[test]
    fn c4_hostile_bytes_never_panic(b in proptest::collection::vec(any::<u8>(), 0..200)) {
        let _ = check_typed(&schema(), &b);
        if let Ok(s) = std::str::from_utf8(&b) {
            let _ = check_free_text(&vocab(), s);
        }
    }
}

// ---------------- the pinned base list and its notice
#[test]
fn d1_the_embedded_list_is_the_pinned_derivation_of_the_system_dictionary() {
    use sha2::{Digest, Sha256};
    let bytes = include_bytes!("../vocab/base-words.txt");
    assert_eq!(hex::encode(Sha256::digest(bytes)), "0dbabac30046fff32a2fcc1cb68c308f4b63857239e796766646c5ef04e9a29a", "derived by scripts/derive-base-words.py from the package wamerican, source sha256 9e66281f7e51445eab6857488ff6e3d768afffadb7fb1adbef5e4617bee4a53b");
    let text = std::str::from_utf8(bytes).unwrap();
    assert_eq!(text.lines().count(), 73_445);
    assert!(
        text.lines()
            .all(|w| !w.is_empty() && w.len() <= 24 && w.bytes().all(|b| b.is_ascii_lowercase())),
        "lower-case letters only, at most 24"
    );
    let mut sorted: Vec<&str> = text.lines().collect();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), 73_445, "sorted and unique");
    assert_eq!(Vocabulary::base().word_count(), 73_445);
}
#[test]
fn d2_the_notice_ships_with_the_list_and_carries_the_whole_licence_text() {
    let n = include_str!("../vocab/NOTICE-wordlist.txt");
    for needle in [
        "MODIFIED FORM of the SCOWL word lists",
        "9e66281f7e51445eab6857488ff6e3d768afffadb7fb1adbef5e4617bee4a53b",
        "Permission to use, copy, modify, distribute and sell these word",
        "that both that copyright notice and this permission notice appear in",
        "Princeton University",
        "Copyright (c) J Ross Beresford 1993-1999",
        "Copyright 1993, Geoff Kuenning",
        "Moby lexicon project is complete",
    ] {
        assert!(n.contains(needle), "the notice lacks: {needle}");
    }
    assert!(
        n.len() > 11_135,
        "the verbatim copyright text (11,135 bytes) plus the header"
    );
}

// ---------------- added after the first mutation run
#[test]
fn e1_digits_split_by_any_marks_or_white_space_but_no_word_are_counted_together() {
    // Test change (EG1h step A): the test used to demand a chain limit of four across marks; now the TOTAL budget of eight carries it. A nine-digit number cut into groups with any single mark must still be refused
    for t in [
        "page 12!345!6789",
        "page 1234, 5678, 9",
        "page 1234. 5678. 9",
        "page (123) (456) (789)",
        "page 123\n456\n789",
        "page 123 / 456 / 789",
        "page 1234;5678;9",
    ] {
        let r = gate(t);
        // `/` is not allowed punctuation at all
        assert!(
            matches!(r, Err(Reason::DigitBudget) | Err(Reason::BadPunctuation)),
            "{t}: {r:?}"
        );
    }
    assert_eq!(gate("page 12!345!6789"), Err(Reason::DigitBudget));
    assert_eq!(gate("page 1234, 5678"), Ok(()), "eight digits in all");
    assert_eq!(gate("page 12, 34"), Ok(()), "four digits in all");
    // a word between two numbers no longer separates anything: the total counts them all
    assert_eq!(gate("page 1234 and 5678"), Ok(()));
    assert_eq!(gate("page 1234, and 5678"), Ok(()));
    assert_eq!(gate("page 1234 and 5678 and 9"), Err(Reason::DigitBudget));
}
#[test]
fn e2_the_size_limits_are_exact_for_text_and_for_typed_bodies() {
    let v = Vocabulary::from_words(&["a"]);
    let exact = "a ".repeat(32 * 1024); // 65,536 bytes
    assert_eq!(exact.len(), 64 * 1024);
    assert_eq!(check_free_text(&v, &exact), Ok(()));
    assert_eq!(
        check_free_text(&v, &format!("{exact}a")),
        Err(Reason::TooLarge)
    );
    let body = |n: usize| {
        let mut b = good().to_string().into_bytes();
        b.resize(n, b' ');
        b
    };
    assert_eq!(
        check_typed(&schema(), &body(64 * 1024)),
        Ok(()),
        "exactly 64 KiB of JSON and white space"
    );
    assert_eq!(
        check_typed(&schema(), &body(64 * 1024 + 1)),
        Err(Reason::TooLarge)
    );
}
#[test]
fn e3_a_number_field_never_holds_more_than_two_to_the_53_minus_1_whatever_its_declared_maximum() {
    let s = Schema::new(vec![("n", Kind::Number(u64::MAX))]);
    let body = |n: u64| format!("{{\"n\":{n}}}");
    assert_eq!(check_typed(&s, body((1 << 53) - 1).as_bytes()), Ok(()));
    assert_eq!(
        check_typed(&s, body(1 << 53).as_bytes()),
        Err(Reason::BadValue)
    );
    assert_eq!(
        check_typed(&s, body(u64::MAX).as_bytes()),
        Err(Reason::BadValue)
    );
}

// ---------------- an id with a fixed shape (generated per request, so it cannot be registered one by one)
#[test]
fn f1_an_id_like_field_is_a_fixed_prefix_and_an_exact_number_of_lower_case_letters_or_digits() {
    let s = Schema::new(vec![("run_id", Kind::IdLike("run-".into(), 6))]);
    let body = |v: &str| format!("{{\"run_id\":{}}}", serde_json::json!(v));
    for ok in ["run-abcdef", "run-a1b2c3", "run-000000"] {
        assert_eq!(check_typed(&s, body(ok).as_bytes()), Ok(()), "{ok}");
    }
    for bad in [
        "run-abcde",
        "run-abcdefg",
        "RUN-abcdef",
        "run-ABCDEF",
        "run-abc_ef",
        "run-abc-ef",
        "run-abc ef",
        "run-abcdéf",
        "run-\u{200b}abcde",
        "xyz-abcdef",
        "",
        "run-",
        "run-abcdef\n",
        "AKIAIOSFODNN7EXAMPLE",
    ] {
        assert_eq!(
            check_typed(&s, body(bad).as_bytes()),
            Err(Reason::BadValue),
            "{bad:?}"
        );
    }
    assert_eq!(check_typed(&s, br#"{"run_id":7}"#), Err(Reason::WrongType));
}
