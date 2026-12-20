//! The supervised child behind the gate's advisory slot: `decide_advised` with a FAKE detector child (no model). The child's closed
//! outcomes reach the signed record as closed advice codes, a hung child cannot hold a decision past its budget plus a stated slack, and a
//! model the policy does not pin never starts a child.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_detector_runtime::{Config, Limits, SupervisedDetector};
use entropa_egress::policy::{DetectorKind, DetectorPin};
use entropa_tiers::cedar::CedarPolicy;
use entropa_tiers::detector::{Advice, DetectorOutcome, PinSource};
use entropa_tiers::{
    Decision, EgressGuard, Gate, Guard, Meter, OfflineVerifier, RecordSink, Request, Retrieval,
    TierRecord,
};
use entropa_tokens::{empty_revocations, issue_a, Claims, Tier, Trust};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const NOW: u64 = 1_800_000_000;
const CORPUS: &str = "00000000000000000000000000000000000000000000000000000000000000aa";
/// What a decision may add on top of the detector's budget: the gate's own steps (token check, policy, record) on a debug build, plus
/// killing and reaping the child. Stated here so a later change to it is deliberate.
const SLACK: Duration = Duration::from_millis(250);

struct F;
impl EgressGuard for F {
    fn check(&self, _: Tier, _: &[u8]) -> Result<Guard, String> {
        Ok(Guard::Allow)
    }
}
impl Retrieval for F {
    fn read(&self, _: &str, _: &str) -> Result<Vec<u8>, String> {
        Ok(b"retrieved passage".to_vec())
    }
}
impl Meter for F {
    fn spent(&self, _: &str) -> u64 {
        0
    }
    fn calls_last_minute(&self, _: &str, _: u64) -> u64 {
        0
    }
}
#[derive(Default)]
struct Keep(Mutex<Vec<String>>);
impl RecordSink for Keep {
    fn write(&self, _: &TierRecord) -> Result<(), String> {
        Ok(())
    }
    fn write_advised(&self, _: &TierRecord, a: &Advice) -> Result<(), String> {
        self.0.lock().unwrap().push(a.detail());
        Ok(())
    }
}
struct Pins(Option<DetectorPin>);
impl PinSource for Pins {
    fn detector_pin(&self, _: Tier) -> Option<DetectorPin> {
        self.0.clone()
    }
}

fn sha256_hex(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(b))
}
fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("s10b-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}
/// A synthetic "model" file (fixed bytes, not a model) and its pin with `budget_ms`.
fn model(tag: &str, budget_ms: u32) -> (PathBuf, DetectorPin) {
    let bytes: Vec<u8> = (0..1024u32).map(|i| (i * 7 + 3) as u8).collect();
    let p = scratch(tag).join("model.bin");
    std::fs::write(&p, &bytes).unwrap();
    let pin = DetectorPin {
        id: "fake-child".into(),
        kind: DetectorKind::Encoder,
        sha256: sha256_hex(&bytes),
        budget_ms,
    };
    (p, pin)
}
fn cfg(tag: &str) -> Config {
    Config {
        program: env!("CARGO_BIN_EXE_entropa-fake-detector").into(),
        args: vec![],
        work_dir: scratch(tag),
        limits: Limits::default(),
    }
}

struct World {
    issuer: Probe,
    verifier: OfflineVerifier,
    cedar: CedarPolicy,
}
fn world() -> World {
    let issuer = Probe::spawn();
    let mut trust = Trust::default();
    trust.add(&issuer.pubkey_hex());
    let verifier = OfflineVerifier {
        trust,
        audience: "node-1".into(),
        skew: 30,
        max_ttl: 3600,
        rev_max_age: 300,
        revocations: Some(empty_revocations(&issuer, NOW)),
    };
    World {
        issuer,
        verifier,
        cedar: CedarPolicy::tiers(),
    }
}
/// An allowed request whose payload is the fake child's command.
fn req(w: &World, payload: &str) -> Request {
    let token = issue_a(
        &w.issuer,
        &Claims {
            token_id: format!("{:032x}", 1),
            subject: "s".into(),
            tier: Tier::T2,
            corpora: vec![CORPUS.into()],
            actions: vec!["call_model".into()],
            spend_cap: 1_000_000,
            rate_cap: 1_000_000,
            not_before: NOW - 10,
            expiry: NOW + 600,
            audience: "node-1".into(),
            parent: None,
        },
    )
    .unwrap();
    Request {
        token,
        parent: None,
        action: "call_model".into(),
        corpus: Some(CORPUS.into()),
        tool: None,
        cost: 1,
        payload: payload.as_bytes().to_vec(),
        text: "question".into(),
    }
}
fn gate<'a>(w: &'a World, sink: &'a dyn RecordSink) -> Gate<'a> {
    Gate {
        verifier: &w.verifier,
        policy: &w.cedar,
        egress: &F,
        retrieval: &F,
        meter: &F,
        sink,
    }
}

#[test]
fn v0_the_supervisor_codes_become_closed_advice_codes_and_any_other_code_stays_error() {
    let (_, pin) = model("v0", 500);
    for (code, want) in [
        ("busy", "error_busy"),
        ("crash", "error_crash"),
        ("bad_frame", "error_bad_frame"),
        ("memory", "error_memory"),
        ("too_large", "error_too_large"),
        ("spawn", "error_spawn"),
        ("stub", "error"),
        ("panic", "error"),
    ] {
        let a = Advice::from_outcome(&pin, &DetectorOutcome::Error(code));
        assert_eq!(a.outcome, want, "{code}");
        assert_eq!((a.score_milli, a.latency_ms), (None, None));
    }
}

#[test]
fn v1_a_model_file_that_does_not_match_its_pin_is_refused_and_no_child_starts() {
    let (p, mut pin) = model("v1", 500);
    pin.sha256 = "00".repeat(32);
    assert_eq!(
        SupervisedDetector::new(cfg("v1"), &p, &pin).err(),
        Some("model_wrong_hash")
    );
    let missing = scratch("v1").join("absent.bin");
    assert_eq!(
        SupervisedDetector::new(cfg("v1"), &missing, &pin).err(),
        Some("model_missing")
    );
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    fn advised(
        w: &World,
        d: &SupervisedDetector,
        pins: &Pins,
        payload: &str,
    ) -> (Decision, String, Duration) {
        let k = Keep::default();
        let t = Instant::now();
        let o = gate(w, &k).decide_advised(&req(w, payload), NOW, pins, d, d.model());
        let took = t.elapsed();
        let a = o.advice.expect("an allowed request carries advice");
        let recorded = k.0.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec![a.detail()],
            "the advice is what was recorded"
        );
        (o.decision, a.detail(), took)
    }
    fn outcome(detail: &str) -> &str {
        detail.split(':').nth(2).unwrap()
    }

    #[test]
    fn v2_decide_advised_records_scored_timeout_crash_and_bad_frame_and_the_decision_stays_allowed()
    {
        let w = world();
        // a 2000 ms budget here (not 300): the budget counts the start of a fresh child (the hang case kills the worker, so the crash
        // case starts a new one) and an aborted child's output closes only after the host's core-dump helper returns; on a loaded CI
        // runner that took longer than 300 ms and the crash was recorded as a timeout. The outcomes asserted are unchanged.
        let (p, pin) = model("v2", 2000);
        let d = SupervisedDetector::new(cfg("v2"), &p, &pin).expect("the adapter starts");
        let pins = Pins(Some(pin.clone()));
        for (payload, want) in [
            ("answer:420", "scored"),
            ("hang", "timeout"),
            ("boom", "error_crash"),
            ("junk", "error_bad_frame"),
            ("flood", "error_bad_frame"),
            ("answer:7", "scored"),
        ] {
            let (dec, detail, _) = advised(&w, &d, &pins, payload);
            assert_eq!(dec, Decision::Allowed, "{payload}");
            assert_eq!(outcome(&detail), want, "{payload}: {detail}");
            assert!(
                !detail.contains(payload.split(':').next().unwrap()),
                "no payload text in {detail}"
            );
        }
        let (_, detail, _) = advised(&w, &d, &pins, "answer:420");
        assert!(detail.starts_with("detector=fake-child:"), "{detail}");
        assert_eq!(detail.split(':').nth(3), Some("420"));
    }

    #[test]
    fn v3_a_second_decision_while_the_child_is_busy_records_error_busy_at_once() {
        let w = world();
        let (p, pin) = model("v3", 2000);
        let d = std::sync::Arc::new(
            SupervisedDetector::new(cfg("v3"), &p, &pin).expect("the adapter starts"),
        );
        let d2 = d.clone();
        let first = std::thread::spawn(move || {
            use entropa_tiers::detector::Detector;
            d2.score(Tier::T2, b"slow:1000", 2000)
        });
        std::thread::sleep(Duration::from_millis(200));
        let (dec, detail, took) = advised(&w, &d, &Pins(Some(pin.clone())), "answer:1");
        assert_eq!(dec, Decision::Allowed);
        assert_eq!(outcome(&detail), "error_busy", "{detail}");
        assert!(took < SLACK, "{took:?}");
        assert!(matches!(
            first.join().unwrap(),
            DetectorOutcome::Scored { .. }
        ));
    }

    #[test]
    fn v4_a_child_that_hangs_every_third_call_never_holds_a_decision_past_the_budget_plus_the_slack(
    ) {
        let w = world();
        let budget = 200;
        let (p, pin) = model("v4", budget);
        let d = SupervisedDetector::new(cfg("v4"), &p, &pin).expect("the adapter starts");
        let pins = Pins(Some(pin.clone()));
        for i in 0..30 {
            let payload = if i % 3 == 2 { "hang" } else { "answer:3" };
            let (dec, detail, took) = advised(&w, &d, &pins, payload);
            assert_eq!(dec, Decision::Allowed);
            assert!(
                took <= Duration::from_millis(budget.into()) + SLACK,
                "decision {i}: {took:?}"
            );
            assert_eq!(
                outcome(&detail),
                if i % 3 == 2 { "timeout" } else { "scored" },
                "decision {i}"
            );
        }
    }

    #[test]
    fn v5_a_pin_mismatch_or_no_pin_never_starts_the_child() {
        let w = world();
        let (p, pin) = model("v5", 500);
        let d = SupervisedDetector::new(cfg("v5"), &p, &pin).expect("the adapter starts");
        let mut other = pin.clone();
        other.sha256 = "11".repeat(32);
        let (_, detail, _) = advised(&w, &d, &Pins(Some(other)), "answer:1");
        assert_eq!(outcome(&detail), "error_pin_mismatch");
        let (_, detail, _) = advised(&w, &d, &Pins(None), "answer:1");
        assert_eq!(outcome(&detail), "error_no_pin");
        assert_eq!(d.worker_pid(), None, "no child was started");
        let (_, detail, _) = advised(&w, &d, &Pins(Some(pin.clone())), "answer:1");
        assert_eq!(outcome(&detail), "scored");
        assert!(d.worker_pid().is_some());
    }
}
