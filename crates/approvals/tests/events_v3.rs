//! Approval events version 3: the request id covers the lifetime and the label too, so a signature on it covers all the terms; checked
//! against vectors made by an independent generator (docs/evidence/approval-v3-gen-vectors.py).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;

use common::{fx, log_with, must, policy_default, subject, Fx, NOW};
use entropa_approvals::*;
use entropa_core::{CheckpointSigner, Probe};
use serde_json::{Map, Value};

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/approval_v3.json")).unwrap()
}

/// The canonical event signed over its digest by a fresh key, as a record payload.
fn payload(canonical: &str, digest_hex: &str) -> String {
    let mut m: Map<String, Value> = serde_json::from_str(canonical).unwrap();
    let digest: [u8; 32] = hex::decode(digest_hex).unwrap().try_into().unwrap();
    let sig = Probe::spawn().try_sign_hex(&digest).unwrap();
    m.insert("sig".into(), Value::String(sig));
    serde_json::to_string(&m).unwrap()
}

/// The first request with some fields changed and everything else as it was, the request id too.
fn first_with(changes: &[(&str, Value)]) -> String {
    let v = vectors();
    let case = &v["requests"][0];
    let mut m: Map<String, Value> =
        serde_json::from_str(case["canonical"].as_str().unwrap()).unwrap();
    for (k, value) in changes {
        match value {
            Value::Null => m.remove(*k),
            other => m.insert((*k).into(), other.clone()),
        };
    }
    payload(
        &serde_json::to_string(&m).unwrap(),
        case["digest_hex"].as_str().unwrap(),
    )
}

#[test]
fn v3_every_vector_decodes_to_the_generators_bytes_digest_and_id() {
    let v = vectors();
    let all = [&v["requests"], &v["answers"]]
        .into_iter()
        .flat_map(|l| l.as_array().unwrap());
    let mut n = 0;
    for case in all {
        let (canonical, digest) = (
            case["canonical"].as_str().unwrap(),
            case["digest_hex"].as_str().unwrap(),
        );
        let why = case["why"].as_str().unwrap_or("an answer");
        let se = decode(&payload(canonical, digest)).unwrap_or_else(|e| panic!("{why}: {e:?}"));
        assert_eq!(
            String::from_utf8(canonical_bytes(&se.event)).unwrap(),
            canonical,
            "{why}"
        );
        assert_eq!(hex::encode(signing_digest(&se.event)), digest, "{why}");
        assert_eq!(decode(&encode(&se).unwrap()).unwrap(), se, "{why}");
        n += 1;
    }
    assert_eq!(n, 16);
}

#[test]
fn v3_the_request_constructor_makes_the_generators_requests() {
    let v = vectors();
    let mut ids = std::collections::BTreeSet::new();
    for case in v["requests"].as_array().unwrap() {
        let f: Value = serde_json::from_str(case["canonical"].as_str().unwrap()).unwrap();
        let s = |k: &str| f[k].as_str().unwrap();
        let e = Event::request_v3(
            s("node"),
            s("actor"),
            f["ts"].as_u64().unwrap(),
            ActionClass::parse(s("action_class")).unwrap(),
            s("subject_hash"),
            s("subject_ref"),
            f["valid_for_secs"].as_u64().unwrap(),
        );
        assert_eq!(
            e.request_id,
            case["request_id"].as_str().unwrap(),
            "{}",
            case["why"]
        );
        assert_eq!(e.version, 3);
        assert!(ids.insert(e.request_id), "{}: an id twice", case["why"]);
    }
}

#[test]
fn v3_a_request_whose_id_does_not_come_from_every_one_of_its_fields_is_refused() {
    let v = vectors();
    assert!(
        decode(&first_with(&[])).is_ok(),
        "the request itself must decode"
    );
    let other = v["requests"][3]["request_id"].as_str().unwrap();
    for (field, value) in [
        ("valid_for_secs", Value::from(86_401)),
        ("subject_ref", Value::from("stage:S3c")),
        ("actor", Value::from("fedcba9876543210")),
        ("action_class", Value::from("spend")),
        ("subject_hash", Value::from("0".repeat(64))),
        ("ts", Value::from(1_700_000_001)),
        ("node", Value::from("0".repeat(64))),
        ("request_id", Value::from(other)),
        ("request_id", Value::from(other.to_uppercase())),
    ] {
        let got = decode(&first_with(&[(field, value)]));
        assert!(got.is_err(), "{field} changed alone was accepted");
    }
}

#[test]
fn v3_an_id_of_one_version_is_refused_in_the_other() {
    let f = fx();
    let node = node_id(&Probe::spawn().pubkey_hex());
    let (class, s) = (ActionClass::Delete, subject("s1"));
    let two = Event::request_for_node(&node, &f.requester_id, NOW, class, &s, "a", 60);
    let three = Event::request_v3(&node, &f.requester_id, NOW, class, &s, "a", 60);
    assert_ne!(two.request_id, three.request_id);
    for (e, id) in [(&two, &three.request_id), (&three, &two.request_id)] {
        assert!(sign(&f.requester, e).is_ok(), "version {}", e.version);
        let mixed = Event {
            request_id: id.clone(),
            ..e.clone()
        };
        assert!(sign(&f.requester, &mixed).is_err(), "version {}", e.version);
    }
}

#[test]
fn v3_the_rules_for_the_fields_are_those_of_version_2() {
    let f = fx();
    let node = node_id(&Probe::spawn().pubkey_hex());
    let ask = |node: &str, label: &str, secs: u64| {
        sign(
            &f.requester,
            &Event::request_v3(
                node,
                &f.requester_id,
                NOW,
                ActionClass::Delete,
                &subject("s"),
                label,
                secs,
            ),
        )
    };
    let long = "a".repeat(65);
    for label in [
        "a\nb",
        "a\u{1b}[31m",
        "a\u{202e}b",
        "a b",
        "é",
        "",
        "a\0",
        long.as_str(),
    ] {
        assert!(ask(&node, label, 60).is_err(), "{label:?} was accepted");
    }
    for secs in [0, 59, 604_801] {
        assert!(
            ask(&node, "a", secs).is_err(),
            "{secs} seconds were accepted"
        );
    }
    for bad in ["", &node[..63], node.to_uppercase().as_str()] {
        assert!(ask(bad, "a", 60).is_err(), "node {bad:?} was accepted");
    }
    assert!(ask(&node, &long[..64], 604_800).is_ok());
    assert!(decode(&first_with(&[("node", Value::Null)])).is_err());
    assert!(decode(&first_with(&[("v", Value::from(4))])).is_err());
}

struct Asked {
    f: Fx,
    short: SignedEvent,
    long: SignedEvent,
}

/// Two questions that differ in the lifetime only.
fn twins() -> Asked {
    let f = fx();
    let node = node_id(&Probe::spawn().pubkey_hex());
    let ask = |secs| {
        must(sign(
            &f.requester,
            &Event::request_v3(
                &node,
                &f.requester_id,
                NOW - 100,
                ActionClass::Delete,
                &subject("s1"),
                "docs-typo",
                secs,
            ),
        ))
    };
    let (short, long) = (ask(200), ask(604_800));
    Asked { f, short, long }
}

#[test]
fn v3_an_approval_opens_the_question_it_was_given_for_and_no_other() {
    let Asked { f, short, long } = twins();
    assert_ne!(short.event.request_id, long.event.request_id);
    let yes = Event::approve_request(&short.event, &f.owner_id, NOW - 50, None, None).unwrap();
    assert_eq!((yes.version, &yes.request_id), (3, &short.event.request_id));
    let log = log_with(&[short, long, must(sign(&f.owner, &yes))]);
    let at = |now| {
        let s = replay(&log, &f.dir, now);
        assert!(s.rejected.is_empty(), "{:?}", s.rejected);
        check(
            &s,
            ActionClass::Delete,
            &subject("s1"),
            now,
            &policy_default(),
        )
    };
    assert!(matches!(at(NOW), GateDecision::Allowed { .. }));
    // the short one is over and the long one was never answered
    assert!(
        matches!(at(NOW + 101), GateDecision::Blocked(_)),
        "{:?}",
        at(NOW + 101)
    );
}

#[test]
fn v3_of_twins_one_denied_and_one_approved_the_approved_one_opens() {
    let Asked { f, short, long } = twins();
    let no = Event::deny_request(
        &short.event,
        &f.owner_id,
        NOW - 60,
        ReasonCode::TooRisky,
        None,
        None,
    )
    .unwrap();
    let yes = Event::approve_request(&long.event, &f.owner_id, NOW - 50, None, None).unwrap();
    let used = Event::consume_request(&long.event, &f.requester_id, NOW - 40).unwrap();
    let mut events = vec![
        short,
        long.clone(),
        must(sign(&f.owner, &no)),
        must(sign(&f.owner, &yes)),
    ];
    let ask = |events: &[SignedEvent]| {
        let s = replay(&log_with(events), &f.dir, NOW);
        assert!(s.rejected.is_empty(), "{:?}", s.rejected);
        check(
            &s,
            ActionClass::Delete,
            &subject("s1"),
            NOW,
            &policy_default(),
        )
    };
    let got = ask(&events);
    assert!(
        matches!(&got, GateDecision::Allowed { request_id, .. } if *request_id == long.event.request_id),
        "{got:?}"
    );
    events.push(must(sign(&f.requester, &used)));
    assert_eq!(
        ask(&events),
        GateDecision::Blocked(BlockReason::AlreadyUsed)
    );
}

#[test]
fn v3_an_answer_has_the_version_of_its_request() {
    let f = fx();
    let node = node_id(&Probe::spawn().pubkey_hex());
    let s = subject("s1");
    let one = Event::request(&f.requester_id, NOW - 100, ActionClass::Delete, &s, "a", 60);
    let two = Event::request_for_node(
        &node,
        &f.requester_id,
        NOW - 100,
        ActionClass::Delete,
        &s,
        "a",
        86_400,
    );
    let three = Event::request_v3(
        &node,
        &f.requester_id,
        NOW - 100,
        ActionClass::Delete,
        &s,
        "a",
        86_400,
    );
    for q in [&one, &two, &three] {
        for a in [
            Event::approve_request(q, &f.owner_id, NOW, None, None).unwrap(),
            Event::deny_request(q, &f.owner_id, NOW, ReasonCode::Other, None, None).unwrap(),
            Event::consume_request(q, &f.requester_id, NOW).unwrap(),
        ] {
            assert_eq!((a.version, &a.request_id), (q.version, &q.request_id));
            // and an answer is no question: nothing is approved by naming one
            assert!(Event::approve_request(&a, &f.owner_id, NOW, None, None).is_err());
        }
    }
    // a question whose id is not that of its fields gets no answer
    let forged = Event {
        request_id: two.request_id.clone(),
        ..three.clone()
    };
    assert!(Event::approve_request(&forged, &f.owner_id, NOW, None, None).is_err());
    // an answer of version 2 to a question of version 3
    let wrong = Event::approve(&f.owner_id, NOW - 50, &three.request_id, None, None).v2();
    let log = log_with(&[
        must(sign(&f.requester, &three)),
        must(sign(&f.owner, &wrong)),
    ]);
    let st = replay(&log, &f.dir, NOW);
    assert_eq!(st.rejected.len(), 1);
    assert!(matches!(
        check(&st, ActionClass::Delete, &s, NOW, &policy_default()),
        GateDecision::Blocked(_)
    ));
}
