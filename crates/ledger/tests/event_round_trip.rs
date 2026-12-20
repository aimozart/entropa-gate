//! Every event kind goes through the writer and the reader and back, and the trip ends: `encode_event` reads its own text
//! back as a backstop, so a reader that called the writer again would never return. Each event read back is the event
//! written, and writing it again gives the same text. Synthetic data and demo keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_core::transparency_log::decode_record;
use entropa_core::Probe;
use entropa_ledger::*;
use std::collections::BTreeSet;

/// Sign `f`, write it, read it back and write it again.
fn round_trip(probe: &Probe, f: &EventFields) -> Kind {
    let ev = must(sign_event(probe, f));
    let text = must(encode_event(&ev));
    let back = must(decode_event(&text));
    assert_eq!(back, ev, "{}", f.kind.as_str());
    assert_eq!(must(encode_event(&back)), text, "{}", f.kind.as_str());
    f.kind
}

#[test]
fn rt1_every_event_kind_round_trips_through_the_writer_and_the_reader() {
    let probe = Probe::spawn();
    let kid = entropa_approvals::key_id(&probe.pubkey_hex());
    let mut seen = BTreeSet::new();
    // the generator's events, as its writer stored them
    let (_, store, _, _) = run_mem(7, 3);
    for i in 0..store.len() {
        let rec = store.record(i).unwrap();
        let (payload, label) = decode_record(&rec).unwrap();
        // the same ledger also holds approval, policy and witness records, which are not events
        if label.as_deref().and_then(Kind::parse).is_none() {
            continue;
        }
        let ev = must(decode_event(&payload));
        assert_eq!(must(encode_event(&ev)), payload, "record {i}");
        seen.insert(ev.fields.kind.as_str());
    }
    // an agent invocation: the sample event as that kind, with the first label, decision and reason the writer accepts
    let a = LabelCode::ALL
        .iter()
        .flat_map(|&l| Decision::ALL.iter().map(move |&d| (l, d)))
        .flat_map(|(l, d)| ReasonCode::ALL.iter().map(move |&r| (l, d, r)))
        .find_map(|(label, decision, reason)| {
            let mut f = sample_fields(&probe);
            f.kind = Kind::AgentInvocation;
            f.label = label;
            f.decision = decision;
            f.reason = reason;
            sign_event(&probe, &f)
                .and_then(|ev| encode_event(&ev))
                .ok()
                .map(|_| f)
        })
        .expect("an agent invocation");
    seen.insert(round_trip(&probe, &a).as_str());
    // the platinum decision
    let p = must(platinum_fields(&PlatinumDecision {
        label: LabelCode::NlQuery,
        decision: Decision::Allow,
        reason: ReasonCode::GuardPassed,
        input: "synthetic question",
        output: "SELECT 1",
        run_id: "run-2026-11-05-s",
        model: AgentMeta {
            provider: Provider::Vertex,
            model_id: "gemini-3.8-flash".into(),
            input_tokens: 120,
            output_tokens: 40,
            cost_micro_usd: 90,
        },
        ts: START,
        key_id: kid.clone(),
    }));
    seen.insert(round_trip(&probe, &p).as_str());
    // each evidence kind, with the first label, decision and reason its builder accepts
    for &kind in Kind::ALL.iter().filter(|k| k.is_evidence()) {
        let f = LabelCode::ALL
            .iter()
            .flat_map(|&l| Decision::ALL.iter().map(move |&d| (l, d)))
            .flat_map(|(l, d)| ReasonCode::ALL.iter().map(move |&r| (l, d, r)))
            .find_map(|(label, decision, reason)| {
                evidence_fields(&EvidenceRecord {
                    kind,
                    label,
                    decision,
                    reason,
                    control: ControlCode::Hipaa164312b,
                    total: 7,
                    passed: 6,
                    flagged: 1,
                    detail: "synthetic detail",
                    run_id: "run-2026-11-05-s",
                    ts: START,
                    key_id: kid.clone(),
                })
                .ok()
            })
            .unwrap_or_else(|| panic!("no evidence event of kind {}", kind.as_str()));
        seen.insert(round_trip(&probe, &f).as_str());
    }
    // a council step
    let c = LabelCode::ALL
        .iter()
        .flat_map(|&l| Handle::ALL.iter().map(move |&h| (l, h)))
        .flat_map(|(l, h)| Decision::ALL.iter().map(move |&d| (l, h, d)))
        .flat_map(|(l, h, d)| ReasonCode::ALL.iter().map(move |&r| (l, h, d, r)))
        .find_map(|(label, actor, decision, reason)| {
            council_fields(&CouncilStep {
                label,
                actor,
                decision,
                reason,
                subject: "synthetic subject",
                session_id: "council-2026-w45",
                model: None,
                ts: START,
                key_id: kid.clone(),
            })
            .ok()
        })
        .expect("a council step");
    seen.insert(round_trip(&probe, &c).as_str());
    // a work event (a test run), as the work ledger's builder writes it
    let w = must(work_fields(
        WorkMeta {
            event: WorkCode::TestRun,
            subject: "builder".into(),
            token_id: "0".repeat(32),
            id: None,
            commit: Some("a".repeat(40)),
            other_commit: None,
            sha256: Some("b".repeat(64)),
            other_sha256: None,
            pr: None,
            counts: vec![7, 0, 1],
            severity: None,
        },
        Handle::ALL[0],
        &kid,
        START,
    ));
    seen.insert(round_trip(&probe, &w).as_str());
    let all: BTreeSet<&str> = Kind::ALL.iter().map(|k| k.as_str()).collect();
    assert_eq!(seen, all, "every kind made the trip");
}
