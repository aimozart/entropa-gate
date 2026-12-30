//! Version 2 of the event, as every reader reads it: its bytes (against vectors made by docs/evidence/record-v2-gen-vectors.py),
//! the forms of names, words and descriptions, and what is refused. Synthetic data, test keys.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "common/v2.rs"]
mod v2;
use entropa_core::Probe;
use entropa_ledger::*;
use proptest::prelude::*;
use serde_json::{json, Value};

const VECTORS: &str = include_str!("vectors/event_v2.json");
const VECTORS_V1: &str = include_str!("vectors/ledger_event_v1.json");

fn vectors() -> Vec<(String, Value)> {
    let v: Vec<Value> = serde_json::from_str(VECTORS).unwrap();
    v.into_iter()
        .map(|c| {
            let text = c["text"].as_str().unwrap();
            (
                c["name"].as_str().unwrap().into(),
                serde_json::from_str(text).unwrap(),
            )
        })
        .collect()
}
/// The vector of that name.
fn of(name: &str) -> Value {
    vectors().into_iter().find(|(n, _)| n == name).unwrap().1
}
fn read(v: &Value) -> Result<EventV2, LedgerError> {
    decode_event_v2(&v2::text(v))
}

#[test]
fn e1_every_vector_reads_as_the_independent_script_wrote_it() {
    let v: Vec<Value> = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(v.len(), 8);
    for c in v {
        let text = c["text"].as_str().unwrap();
        let ev = decode_event_v2(text).unwrap_or_else(|e| panic!("{}: {e:?}", c["name"]));
        assert_eq!(ev.canonical(), c["canonical"].as_str().unwrap());
        assert_eq!(hex::encode(ev.digest()), c["digest"].as_str().unwrap());
        assert_eq!(ev.text(), text);
        assert_eq!(decode_any(text), Ok(AnyEvent::V2(Box::new(ev))));
        assert!(decode_event(text).is_err(), "version 1 never reads it");
    }
}

#[test]
fn e2_the_closed_lists_never_change() {
    assert_eq!(LABELS_V2.join(" "), "nl_query ml_score rag_answer chat summary content_draft classification extraction translation recommendation moderation document_review image_analysis code_generation code_review tool_call agent_action");
    assert_eq!(REASONS_V2.join(" "), "none policy_deny gate_pending gate_denied human_required within_limits needs_review cited_receipts guard_passed guard_refused injection_suspected check_passed check_failed user_request cost_limit rate_limit low_confidence sensitive_data out_of_scope model_error timeout");
    assert_eq!(PROVIDERS_V2.join(" "), "bedrock vertex azure local sparkml fake openai anthropic google cohere mistral ollama groq xai deepseek huggingface openrouter");
    assert_eq!(ACTORS_V2.join(" "), "human-principal orchestrator-agent builder-agent operator-agent critic-agent contestor-agent observer-agent scheduler-agent");
    assert_eq!(REFUSED_NAMES.join(" "), "null none true false undefined unset unknown not-set not-recorded version-1 synthetic verified checked");
    assert_eq!((MAX_OWN_WORDS, MAX_WORD_DEFINITIONS, MAX_NAMES), (64, 4, 8));
}

#[test]
fn e3_every_field_must_be_there_once_in_its_type_and_no_other() {
    let mut let_through = Vec::new();
    for (name, good) in vectors() {
        assert!(read(&good).is_ok(), "control {name}");
        let mut bad: Vec<(String, Value)> = Vec::new();
        let paths: Vec<String> = good
            .as_object()
            .unwrap()
            .iter()
            .flat_map(|(k, v)| {
                let inner = v.as_object().into_iter().flatten();
                std::iter::once(format!("/{k}")).chain(inner.map(move |(i, _)| format!("/{k}/{i}")))
            })
            .collect();
        for p in &paths {
            let (parent, key) = p.rsplit_once('/').unwrap();
            let mut without = good.clone();
            without
                .pointer_mut(parent)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove(key);
            bad.push((format!("{name}: without {p}"), without));
            for other in [
                json!([]),
                json!({}),
                json!(-1),
                json!(1.5),
                json!(9_007_199_254_740_992u64),
                json!(""),
                json!("no such\nword"),
            ] {
                let mut wrong = good.clone();
                if *wrong.pointer(p).unwrap() == other {
                    continue;
                }
                *wrong.pointer_mut(p).unwrap() = other.clone();
                bad.push((format!("{name}: {p} is {other}"), wrong));
            }
        }
        for parent in ["", "/agent", "/work"] {
            let mut more = good.clone();
            if let Some(Value::Object(m)) = more.pointer_mut(parent) {
                m.insert("note".into(), json!("x"));
                bad.push((format!("{name}: one more field in '{parent}'"), more));
            }
        }
        for (f, v) in [
            ("v", json!(1)),
            ("v", json!(3)),
            ("type", json!("explorer.event")),
            ("kind", json!("evidence.change")),
            ("kind", json!("council.step")),
            ("key_id", json!("0123456789ABCDEF")),
        ] {
            let mut wrong = good.clone();
            wrong[f] = v.clone();
            bad.push((format!("{name}: {f} is {v}"), wrong));
        }
        // null only where a name or a description may be left out
        for p in paths.iter().filter(|p| {
            ![
                "/tenant",
                "/handle",
                "/tenant_text",
                "/handle_text",
                "/text",
            ]
            .contains(&p.as_str())
        }) {
            let mut wrong = good.clone();
            let at = wrong.pointer_mut(p).unwrap();
            if !at.is_null() {
                *at = Value::Null;
                bad.push((format!("{name}: {p} is null"), wrong));
            }
        }
        let_through.extend(
            bad.into_iter()
                .filter(|(_, v)| read(v).is_ok())
                .map(|b| b.0),
        );
        let text = v2::text(&good);
        for (what, other) in [
            ("a space", text.replacen(',', ", ", 1)),
            ("a line break", format!("{text}\n")),
            (
                "a field twice",
                text.replacen("\"ts\":", "\"ts\":1,\"ts\":", 1),
            ),
            ("an escape", text.replacen("owner", "\\u006fwner", 1)),
        ] {
            if other != text && decode_event_v2(&other).is_ok() {
                let_through.push(format!("{name}: {what}"));
            }
        }
    }
    assert!(let_through.is_empty(), "{let_through:#?}");
}

#[test]
fn e4_names_words_and_descriptions_at_their_limits() {
    let n32 = "a".repeat(32);
    let n33 = "a".repeat(33);
    let good = ["a", "0", "a-b", "a-b-c", "9-lives", n32.as_str(), "entropa"];
    let mut bad = vec![
        "", "-", "-a", "a-", "a--b", "xn--a", "A", "aB", "a b", "a_b", "a.b", "a\n", "\u{430}",
        "x-a", &n33,
    ];
    bad.extend(REFUSED_NAMES);
    for s in good {
        assert!(is_owner_name(s), "{s:?}");
        assert!(is_own_word(&format!("x-{s}")) && !is_own_word(s), "x-{s:?}");
    }
    for s in bad {
        assert!(!is_owner_name(s), "{s:?}");
    }
    for s in [
        "", "x", "x-", "x--a", "x-a-", "X-a", "x_a", "x-A", "chat", "x-a b",
    ] {
        assert!(!is_own_word(s), "{s:?}");
    }
    assert!(!is_own_word(&format!("x-{n33}")));
    assert!(is_own_word("x-verified"), "the mark stays with it");
    let long = "ab ".repeat(66) + "ab";
    assert_eq!(long.len(), 200);
    for s in [
        "a",
        "ISO 27001 and ISO 42001",
        "since 2024",
        "<b>\"&'\\",
        "12345 12345",
        &long,
    ] {
        assert!(is_description(s), "{s:?}");
    }
    for s in [
        "",
        " a",
        "a ",
        "a  b",
        "a\tb",
        "a\nb",
        "a\u{7f}",
        "caf\u{e9}",
        "\u{202e}a",
        "a@b",
        "123456",
        "call 5551234567",
        &format!("{long}a"),
    ] {
        assert!(!is_description(s), "{s:?}");
    }
    // every byte by itself, in the middle of each
    for b in 0..=255u8 {
        let c = char::from(b);
        let s = format!("a{c}b");
        let letter = c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
        assert_eq!(is_owner_name(&s), letter, "{b}");
        assert_eq!(is_own_word(&format!("x-{s}")), letter, "{b}");
        assert_eq!(
            is_description(&s),
            (0x20..=0x7e).contains(&b) && c != '@',
            "{b}"
        );
    }
}

#[test]
fn e5_the_decoder_holds_every_name_word_and_description_to_its_form() {
    let mut let_through = Vec::new();
    let cases: [(&str, &str, &[&str]); 12] = [
        ("names", "/tenant", &["", "A", "null", "a--b", "x-a"]),
        ("names", "/handle", &["", "jane doe", "verified", "x-a"]),
        ("names", "/tenant_text", &["", " a", "a@b", "123456"]),
        ("names", "/handle_text", &["", "caf\u{e9}", "a\nb"]),
        ("names", "/ledger", &["evidence", "Work", ""]),
        ("word", "/word", &["loan-review", "chat", "x-", "x-A"]),
        ("word", "/text", &["", "a  b"]),
        ("word", "/list", &["decision", "severity", "Label"]),
        ("decision", "/tenant", &["A", "none"]),
        (
            "decision",
            "/label",
            &["loan-review", "claims_triage", "case_review", "x-A"],
        ),
        (
            "decision",
            "/reason",
            &["human_approved", "council_accepted", "x-"],
        ),
        ("work", "/actor", &["agent-entropa", "generator", "bot"]),
    ];
    for (vector, path, texts) in cases {
        for t in texts {
            let mut v = of(vector);
            *v.pointer_mut(path).unwrap() = json!(t);
            if read(&v).is_ok() {
                let_through.push(format!("{vector}{path}={t:?}"));
            }
        }
    }
    let mut v = of("decision");
    v["agent"]["provider"] = json!("other");
    assert!(read(&v).is_err());
    for (name, text) in [("tenant", "tenant_text"), ("handle", "handle_text")] {
        let mut v = of("names");
        v[name] = Value::Null;
        assert!(read(&v).is_err(), "a description without its {name}");
        v[text] = Value::Null;
        assert!(read(&v).is_ok(), "without both");
    }
    assert!(let_through.is_empty(), "{let_through:#?}");
}

#[test]
fn e6_a_work_record_has_only_what_its_work_block_gives_it() {
    for (f, v) in [
        ("subject_hash", json!("5".repeat(64))),
        ("label", json!("chat")),
        ("decision", json!("allow")),
        ("reason", json!("user_request")),
        ("agent", of("decision")["agent"].clone()),
    ] {
        let mut e = of("work");
        assert!(read(&e).is_ok(), "control");
        e[f] = v;
        assert!(read(&e).is_err(), "{f}");
    }
    let mut e = of("work");
    e["work"]["severity"] = Value::Null;
    assert!(read(&e).is_err(), "the shape of a finding");
}

#[test]
fn e7_no_version_passes_as_the_other_and_the_signature_is_of_the_key() {
    let (k, other) = (Probe::spawn(), Probe::spawn());
    let all = [
        v2::names(&k, "decisions", Some("acme"), false),
        v2::word(&k, "label", "x-a", None),
        v2::decision(&k, 1, Some("acme"), false, "x-a"),
        v2::work(&k, 1, None, true, "x-bot"),
    ];
    for fields in all {
        let text = v2::signed(&k, fields.clone());
        let pk = k.pubkey_hex();
        assert!(matches!(verify_any(&text, &pk), Ok(AnyEvent::V2(_))));
        assert!(matches!(
            verify_any(&text, &other.pubkey_hex()),
            Err(LedgerError::Verify(_))
        ));
        // signed as version 1 signs
        let mut crossed = fields.clone();
        let digest = event_digest(v2::text(&fields).as_bytes());
        crossed["sig"] = json!(k.sign_hex(&digest));
        assert!(matches!(
            verify_any(&v2::text(&crossed), &pk),
            Err(LedgerError::Verify(_))
        ));
    }
    // every version 1 event signed as version 2 signs, and one that calls itself version 2
    let v1: Value = serde_json::from_str(VECTORS_V1).unwrap();
    let cases = v1["cases"].as_array().or(v1.as_array()).unwrap();
    assert!(cases.len() > 3);
    for c in cases {
        let mut e: Value = serde_json::from_str(c["canonical"].as_str().unwrap()).unwrap();
        for (digest, ok) in [
            (event_digest(v2::text(&e).as_bytes()), true),
            (event_digest_v2(v2::text(&e).as_bytes()), false),
        ] {
            let mut s = e.clone();
            s["sig"] = json!(k.sign_hex(&digest));
            let s = v2::text(&s);
            let r = verify_any(&s, &k.pubkey_hex());
            assert_eq!(r.is_ok(), ok, "{r:?}");
            assert_eq!(
                decode_any(&s),
                decode_event(&s).map(|e| AnyEvent::V1(Box::new(e)))
            );
        }
        e["v"] = json!(2);
        assert!(decode_any(&v2::signed(&k, e)).is_err());
    }
}

#[test]
fn e8_what_is_no_event_gets_the_answer_of_version_1() {
    for text in [
        "",
        "{}",
        "[]",
        "2",
        r#"{"v":3}"#,
        r#"{"v":"2"}"#,
        "not an event",
    ] {
        let (any, one) = (decode_any(text), decode_event(text));
        assert_eq!(any.unwrap_err(), one.unwrap_err(), "{text}");
    }
    let mut long = v2::text(&of("names"));
    long.push_str(&" ".repeat(MAX_EVENT_BYTES));
    assert!(matches!(decode_event_v2(&long), Err(LedgerError::Limit(_))));
}

#[test]
fn e10_a_version_2_record_names_the_key_that_signed_it_and_no_other() {
    let k = Probe::from_signing_key_hex(&"2a".repeat(32)).unwrap();
    let another = entropa_approvals::key_id(&Probe::spawn().pubkey_hex());
    for v in [
        v2::names(&k, "decisions", None, false),
        v2::word(&k, "label", "x-a", None),
        v2::decision(&k, 1, None, false, "chat"),
        v2::work(&k, 1, None, false, "builder-agent"),
    ] {
        verify_any(&v2::signed(&k, v.clone()), &k.pubkey_hex()).unwrap();
        for id in ["0123456789abcdef", &another] {
            let mut foreign = v.clone();
            foreign["key_id"] = json!(id);
            let text = v2::signed(&k, foreign);
            assert!(decode_event_v2(&text).is_ok(), "its form is right");
            let e = format!("{:?}", verify_any(&text, &k.pubkey_hex()).err());
            assert!(e.contains("key id is not that of the key"), "{e}");
        }
    }
}

#[test]
fn e11_the_verdict_on_a_version_1_record_with_another_key_id_does_not_change() {
    let k = Probe::from_signing_key_hex(&"2a".repeat(32)).unwrap();
    let f = work_fields(
        v2::meta(1),
        Handle::BuilderAgent,
        "0123456789abcdef",
        v2::TS,
    )
    .unwrap();
    let text = encode_event(&sign_event(&k, &f).unwrap()).unwrap();
    assert!(verify_any(&text, &k.pubkey_hex()).is_ok());
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 400, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn e9_what_is_read_is_the_text_it_came_from(
        tenant in proptest::option::of("[a-z0-9-]{1,34}"), synthetic: bool,
        label in "(x-)?[a-z_-]{1,12}", text in proptest::option::of("[ -~]{0,204}"), n in 0..=9_007_199_254_740_993u64,
    ) {
        let k = Probe::from_signing_key_hex(&"2a".repeat(32)).unwrap();
        let mut names = v2::names(&k, "decisions", tenant.as_deref(), synthetic);
        names["tenant_text"] = json!(text);
        let t_ok = tenant.as_deref().is_none_or(is_owner_name);
        let d_ok = text.as_deref().is_none_or(is_description);
        let mut dec = v2::decision(&k, 1, tenant.as_deref(), synthetic, &label);
        dec["ts"] = json!(n);
        let l_ok = LABELS_V2.contains(&label.as_str()) || is_own_word(&label);
        for (v, ok) in [
            (names, t_ok && d_ok && (tenant.is_some() || text.is_none())),
            (dec, t_ok && l_ok && n < 1 << 53),
        ] {
            let mut v = v;
            v["sig"] = json!("ab");
            let r = read(&v);
            prop_assert_eq!(r.is_ok(), ok, "{}", v);
            if let Ok(e) = r {
                prop_assert_eq!(e.text(), v2::text(&v));
            }
        }
    }
}
