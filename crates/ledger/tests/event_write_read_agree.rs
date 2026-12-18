//! No writer can append an event the reader would refuse: `encode_event` refuses any event that `decode_event` would not
//! read back (here model fields and numbers the reader bounds), so one bad request can never make a ledger unverifiable.
//! Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_ledger::*;

const MAX_SAFE: u64 = (1 << 53) - 1;

fn probe() -> Probe {
    Probe::from_signing_key_hex(&"ab".repeat(32)).unwrap()
}

fn base() -> EventFields {
    platinum_fields(&PlatinumDecision {
        label: LabelCode::NlQuery,
        decision: Decision::Allow,
        reason: ReasonCode::GuardPassed,
        input: "question",
        output: "answer",
        run_id: "run-1",
        model: AgentMeta {
            provider: Provider::Vertex,
            model_id: "gemini-3.8-flash".into(),
            input_tokens: 120,
            output_tokens: 40,
            cost_micro_usd: 90,
        },
        ts: 1_800_000_000,
        key_id: "0123456789abcdef".into(),
    })
    .unwrap()
}

fn encodes(f: &EventFields) -> bool {
    encode_event(&sign_event(&probe(), f).unwrap()).is_ok()
}

fn with_agent(change: impl Fn(&mut AgentMeta)) -> EventFields {
    let mut f = base();
    change(f.agent.as_mut().unwrap());
    f
}

#[test]
fn e1_model_ids_the_reader_refuses_are_refused_at_the_write() {
    for bad in ["", "gemini 3.8 flash", "modèle", "a\nb", &"m".repeat(65)] {
        let f = with_agent(|a| a.model_id = bad.to_string());
        assert!(!encodes(&f), "{bad:?} was written");
    }
    assert!(encodes(&with_agent(|a| a.model_id = "m".repeat(64))));
}

#[test]
fn e2_model_numbers_above_2_53_are_refused_at_the_write() {
    for v in [MAX_SAFE + 1, u64::MAX] {
        assert!(
            !encodes(&with_agent(|a| a.input_tokens = v)),
            "input_tokens {v}"
        );
        assert!(
            !encodes(&with_agent(|a| a.output_tokens = v)),
            "output_tokens {v}"
        );
        assert!(
            !encodes(&with_agent(|a| a.cost_micro_usd = v)),
            "cost_micro_usd {v}"
        );
    }
    assert!(encodes(&with_agent(|a| {
        a.input_tokens = MAX_SAFE;
        a.output_tokens = MAX_SAFE;
        a.cost_micro_usd = MAX_SAFE;
    })));
}

#[test]
fn e3_other_fields_the_reader_bounds_are_refused_at_the_write() {
    let mut f = base();
    f.ts = MAX_SAFE + 1;
    assert!(!encodes(&f), "ts above 2^53 - 1");
    let mut f = base();
    f.key_id = "NOT-HEX".into();
    assert!(!encodes(&f), "key_id");
    let mut f = base();
    f.subject_hash = "00".into();
    assert!(!encodes(&f), "subject_hash");
}

#[test]
fn e4_everything_encode_event_returns_decodes() {
    let ev = sign_event(&probe(), &base()).unwrap();
    let text = encode_event(&ev).unwrap();
    assert_eq!(decode_event(&text).unwrap(), ev);
}
