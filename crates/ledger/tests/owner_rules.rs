//! The rules over a whole ledger with version 2 records, each broken by itself. Synthetic data, test keys.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "common/v2.rs"]
mod v2;
use entropa_core::transparency_log::decode_record;
use entropa_core::Probe;
use entropa_ledger::*;
use serde_json::{json, Value};

const DEC: Option<LedgerKind> = Some(LedgerKind::Decisions);
const WORK: Option<LedgerKind> = Some(LedgerKind::Work);

fn key() -> Probe {
    Probe::from_signing_key_hex(&"2b".repeat(32)).unwrap()
}
fn any(v: &Value) -> AnyEvent {
    let mut v = v.clone();
    v["sig"] = json!("ab");
    decode_any(&v2::text(&v)).unwrap()
}
/// A decision of version 1.
fn old() -> AnyEvent {
    let (payload, _) = decode_record(&v2::old_decision(&key(), 1)).unwrap();
    decode_any(&payload).unwrap()
}
/// Where and why the rules stop; `None` when they take everything.
fn run(ledger: Option<LedgerKind>, events: &[AnyEvent]) -> Option<(usize, &'static str)> {
    let mut rules = OwnerRules::new(ledger);
    events
        .iter()
        .enumerate()
        .find_map(|(i, e)| rules.next(e).err().map(|why| (i, why)))
}

#[test]
fn r1_version_1_first_then_the_names_then_version_2_and_never_back() {
    let k = key();
    let names = any(&v2::names(&k, "decisions", Some("acme"), false));
    let d = |n| any(&v2::decision(&k, n, Some("acme"), false, "chat"));
    let sound = [old(), old(), names.clone(), d(1), d(2)];
    assert_eq!(run(DEC, &sound), None);
    assert_eq!(run(DEC, &sound[2..]), None, "names as record 0");
    assert_eq!(run(DEC, &sound[..2]), None, "version 1 only");
    assert_eq!(run(None, &sound[..2]), None);
    assert_eq!(
        run(DEC, &[names.clone(), d(1), old()]),
        Some((2, "a version 1 record after a version 2 record"))
    );
    for first in [d(1), any(&v2::word(&k, "label", "x-a", None))] {
        assert_eq!(
            run(DEC, &[old(), first, names.clone()]),
            Some((1, "a version 2 record before the owner's names"))
        );
    }
    assert_eq!(
        run(None, &[old(), names]),
        Some((1, "a version 2 record in a ledger that holds none"))
    );
}

#[test]
fn r2_the_names_in_a_record_are_those_in_force() {
    let k = key();
    let no = "its names are not those in force";
    let names = |t, s| any(&v2::names(&k, "decisions", t, s));
    let d = |t, s| any(&v2::decision(&k, 1, t, s, "chat"));
    let (a, b) = (Some("acme"), Some("other"));
    assert_eq!(
        run(
            DEC,
            &[names(a, false), d(a, false), names(b, true), d(b, true)]
        ),
        None
    );
    for wrong in [d(b, false), d(None, false), d(a, true)] {
        assert_eq!(run(DEC, &[names(a, false), wrong]), Some((1, no)));
    }
    assert_eq!(
        run(DEC, &[names(a, false), names(b, false), d(a, false)]),
        Some((2, no)),
        "the names before the last change"
    );
    let mut handle = v2::decision(&k, 1, a, false, "chat");
    handle["handle"] = json!("bot");
    assert_eq!(run(DEC, &[names(a, false), any(&handle)]), Some((1, no)));
    let w = |t, s| any(&v2::work(&k, 1, t, s, "builder-agent"));
    let of_work = any(&v2::names(&k, "work", a, true));
    assert_eq!(run(WORK, &[of_work.clone(), w(a, true)]), None);
    assert_eq!(run(WORK, &[of_work, w(a, false)]), Some((1, no)));
}

#[test]
fn r3_an_own_word_counts_from_its_record_on_and_in_its_list_only() {
    let k = key();
    let no = "an owner's word that no record before it defines";
    let names = any(&v2::names(&k, "decisions", None, false));
    let def = |list, w| any(&v2::word(&k, list, w, None));
    let mut parts = v2::decision(&k, 1, None, false, "x-a");
    let use_label = any(&parts);
    assert_eq!(
        run(
            DEC,
            &[names.clone(), def("label", "x-a"), use_label.clone()]
        ),
        None
    );
    for before in [def("reason", "x-a"), def("label", "x-b")] {
        assert_eq!(
            run(DEC, &[names.clone(), before, use_label.clone()]),
            Some((2, no))
        );
    }
    assert_eq!(
        run(DEC, &[names.clone(), use_label, def("label", "x-a")]),
        Some((1, no))
    );
    parts["label"] = json!("chat");
    let mut reason = parts.clone();
    reason["reason"] = json!("x-a");
    let mut provider = parts;
    provider["agent"]["provider"] = json!("x-a");
    for (list, e) in [("reason", any(&reason)), ("provider", any(&provider))] {
        assert_eq!(
            run(DEC, &[names.clone(), e.clone()]),
            Some((1, no)),
            "{list}"
        );
        assert_eq!(run(DEC, &[names.clone(), def(list, "x-a"), e]), None);
    }
    let of_work = any(&v2::names(&k, "work", None, false));
    let w = any(&v2::work(&k, 1, None, false, "x-a"));
    assert_eq!(run(WORK, &[of_work.clone(), w.clone()]), Some((1, no)));
    assert_eq!(run(WORK, &[of_work, def("actor", "x-a"), w]), None);
}

#[test]
fn r4_each_ledger_has_its_own_lists_and_records() {
    let k = key();
    let names = |l| any(&v2::names(&k, l, None, false));
    let other = "its owner's names are for another ledger";
    assert_eq!(run(DEC, &[names("work")]), Some((0, other)));
    assert_eq!(run(WORK, &[names("decisions")]), Some((0, other)));
    let list = "an owner's word for a list this ledger does not have";
    let def = |l| any(&v2::word(&k, l, "x-a", None));
    assert_eq!(
        run(DEC, &[names("decisions"), def("actor")]),
        Some((1, list))
    );
    for l in ["label", "reason", "provider"] {
        assert_eq!(run(WORK, &[names("work"), def(l)]), Some((1, list)), "{l}");
    }
    let no = "not a record of this ledger";
    let w = any(&v2::work(&k, 1, None, false, "builder-agent"));
    let d = any(&v2::decision(&k, 1, None, false, "chat"));
    assert_eq!(run(DEC, &[names("decisions"), w]), Some((1, no)));
    assert_eq!(run(WORK, &[names("work"), d]), Some((1, no)));
}

#[test]
fn r5_the_owner_records_have_a_bound() {
    let k = key();
    let names = any(&v2::names(&k, "decisions", None, false));
    let mut all = vec![names.clone(); 8];
    let def = |l: &str, i: usize| any(&v2::word(&k, l, &format!("x-w{i}"), None));
    for l in ["label", "reason", "provider"] {
        for i in 0..64 {
            all.extend(vec![def(l, i); 4]);
        }
    }
    assert_eq!(all.len(), 776);
    assert_eq!(run(DEC, &all), None, "the most a ledger can hold");
    let more = |e: AnyEvent| run(DEC, &[&all[..], &[e]].concat()).unwrap();
    assert_eq!(more(names.clone()), (776, "the names are set too often"));
    assert_eq!(
        more(def("label", 64)),
        (776, "too many owner's words in one list")
    );
    assert_eq!(
        more(def("label", 63)),
        (776, "an owner's word is defined too often")
    );
    // the 65th record for a known word is no 65th word
    let mut words: Vec<AnyEvent> = (0..64).map(|i| def("label", i)).collect();
    words.insert(0, names);
    words.push(def("label", 0));
    assert_eq!(run(DEC, &words), None);
}

#[test]
fn r6_a_place_is_shown_with_what_was_in_force_there() {
    let k = key();
    let names = |t| any(&v2::names(&k, "decisions", Some(t), false));
    let def = |t| any(&v2::word(&k, "label", "x-a", t));
    let events = [
        old(),
        names("acme"),
        def(None),
        def(Some("first")),
        names("other"),
        def(Some("second")),
    ];
    let mut rules = OwnerRules::new(DEC);
    for e in &events {
        rules.next(e).unwrap();
    }
    assert_eq!(rules.seen(), 6);
    let tenant = |at| {
        let (n, changed) = rules.names_at(at)?;
        Some((n.tenant.clone().unwrap(), changed))
    };
    assert_eq!(tenant(0), None);
    assert_eq!(tenant(1), Some(("acme".into(), true)));
    assert_eq!(tenant(3), Some(("acme".into(), true)));
    assert_eq!(tenant(4), Some(("other".into(), false)));
    let text = |at| rules.word_at(at, WordList::Label, "x-a");
    assert_eq!(text(1), None);
    assert_eq!(text(2), Some((None, true)));
    assert_eq!(text(4), Some((Some("first"), true)));
    assert_eq!(text(5), Some((Some("second"), false)));
    assert_eq!(rules.word_at(5, WordList::Reason, "x-a"), None);
}

#[test]
fn r7_changed_later_is_said_only_of_what_gets_another_value() {
    let k = key();
    let names = |handle: &str, text: &str, synthetic| {
        let mut n = v2::names(&k, "decisions", Some("acme"), synthetic);
        n["handle"] = json!(handle);
        n["tenant_text"] = json!("A bank");
        n["handle_text"] = json!(text);
        any(&n)
    };
    let def = |t| any(&v2::word(&k, "label", "x-a", t));
    let mut used = v2::decision(&k, 1, Some("acme"), false, "x-a");
    used["handle"] = json!("bot");
    let start = [names("bot", "A bot", false), def(Some("text")), any(&used)];
    // what the page says of the decision after `more`: the names as a whole, then each name, then the own word
    let said = |more: &[AnyEvent]| {
        let mut rules = OwnerRules::new(DEC);
        let all = [&start[..], more].concat();
        for e in &all {
            rules.next(e).unwrap();
        }
        let AnyEvent::V2(ev) = &all[2] else { panic!() };
        let own: Vec<(String, bool)> = rules
            .own_texts(2, ev)
            .into_iter()
            .map(|t| (t.word, t.changed_later))
            .collect();
        assert_eq!(own.len(), 3);
        assert_eq!((&*own[0].0, &*own[1].0, &*own[2].0), ("acme", "bot", "x-a"));
        let word = rules.word_at(2, WordList::Label, "x-a").unwrap().1;
        assert_eq!(word, own[2].1);
        (rules.names_at(2).unwrap().1, own[0].1, own[1].1, own[2].1)
    };
    let same = [names("bot", "A bot", false), def(Some("text"))];
    assert_eq!(said(&[]), (false, false, false, false));
    assert_eq!(said(&same), (false, false, false, false), "the same again");
    let text = names("bot", "Another", false);
    assert_eq!(
        said(std::slice::from_ref(&text)),
        (true, false, true, false),
        "a text"
    );
    assert_eq!(
        said(&[text, same[0].clone()]),
        (true, false, true, false),
        "and back"
    );
    assert_eq!(
        said(&[names("bot", "A bot", true)]),
        (true, false, false, false),
        "the mark"
    );
    assert_eq!(said(&[def(None)]), (false, false, false, true), "a word");
}

#[test]
fn r8_the_tenant_the_handle_and_the_mark_are_told_apart() {
    let k = key();
    let names = |tenant: &str, handle: &str, synthetic| {
        let mut n = v2::names(&k, "decisions", Some(tenant), synthetic);
        n["handle"] = json!(handle);
        any(&n)
    };
    let after = |later: AnyEvent| {
        let mut rules = OwnerRules::new(DEC);
        rules.next(&names("a", "b", false)).unwrap();
        rules.next(&later).unwrap();
        assert_eq!(rules.names_changed_after(1), [false; 3], "the last one");
        rules.names_changed_after(0)
    };
    assert_eq!(after(names("a", "b", false)), [false, false, false]);
    assert_eq!(after(names("c", "b", false)), [true, false, false]);
    assert_eq!(after(names("a", "c", false)), [false, true, false]);
    assert_eq!(after(names("a", "b", true)), [false, false, true]);
}
