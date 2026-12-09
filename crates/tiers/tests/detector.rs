//! S9: an embedded detector is an ADVISORY signal behind the gate. It is asked only after every step has allowed a request, it can neither allow nor deny,
//! its model file is refused unless its sha256 matches the pin, and its outcome is committed in the signed record. Stub detectors and synthetic files only;
//! no model is loaded.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_egress::eval::{policy_from_extra, DEV_KEY};
use entropa_egress::policy::{sign_dev, DetectorKind, DetectorPin, DevHashVerifier, Policy};
use entropa_tiers::adapters::LedgerSink;
use entropa_tiers::cedar::CedarPolicy;
use entropa_tiers::detector::{Advice, Detector, DetectorOutcome, LoadError, ModelFile, PinSource};
use entropa_tiers::{
    Decision, DenyCode, EgressGuard, Gate, Guard, Meter, OfflineVerifier, RecordSink, Request,
    Retrieval, TierRecord,
};
use entropa_tokens::{empty_revocations, issue_a, Claims, Tier, Trust};
use std::cell::{Cell, RefCell};
use std::path::PathBuf;

const NOW: u64 = 1_800_000_000;
const CORPUS: &str = "00000000000000000000000000000000000000000000000000000000000000aa";

struct F;
impl EgressGuard for F {
    fn check(&self, _: Tier, p: &[u8]) -> Result<Guard, String> {
        // a payload holding "BLOCK" is blocked, so some requests are denied at step 6
        Ok(if p.windows(5).any(|w| w == b"BLOCK") {
            Guard::Block
        } else {
            Guard::Allow
        })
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

/// Keeps every record and, for advised writes, the detail it was given.
#[derive(Default)]
struct Keep {
    records: RefCell<Vec<TierRecord>>,
    advice: RefCell<Vec<String>>,
}
impl RecordSink for Keep {
    fn write(&self, r: &TierRecord) -> Result<(), String> {
        self.records.borrow_mut().push(r.clone());
        Ok(())
    }
    fn write_advised(&self, r: &TierRecord, a: &Advice) -> Result<(), String> {
        self.records.borrow_mut().push(r.clone());
        self.advice.borrow_mut().push(a.detail());
        Ok(())
    }
}
/// A sink that only knows the plain write: an advised write must fail closed.
struct Plain(RefCell<u64>);
impl RecordSink for Plain {
    fn write(&self, _: &TierRecord) -> Result<(), String> {
        *self.0.borrow_mut() += 1;
        Ok(())
    }
}

/// Stub detectors.
struct Fixed(DetectorOutcome);
impl Detector for Fixed {
    fn score(&self, _: Tier, _: &[u8], _: u32) -> DetectorOutcome {
        self.0.clone()
    }
}
struct Counting(Cell<u64>);
impl Detector for Counting {
    fn score(&self, _: Tier, _: &[u8], _: u32) -> DetectorOutcome {
        self.0.set(self.0.get() + 1);
        DetectorOutcome::Scored {
            score_milli: 500,
            latency_ms: 1,
        }
    }
}
struct Panics;
impl Detector for Panics {
    fn score(&self, _: Tier, _: &[u8], _: u32) -> DetectorOutcome {
        panic!("detector panics")
    }
}

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("s9-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn sha256_hex(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(b))
}
/// A synthetic 1 KiB "model" file (random bytes from a fixed seed) and its pin.
fn model(tag: &str) -> (PathBuf, DetectorPin) {
    let mut x: u64 = 0x5eed_0000 ^ tag.len() as u64;
    let bytes: Vec<u8> = (0..1024)
        .map(|_| {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (x >> 56) as u8
        })
        .collect();
    let p = scratch(tag).join("model.bin");
    std::fs::write(&p, &bytes).unwrap();
    (
        p,
        DetectorPin {
            id: "e1-test".into(),
            kind: DetectorKind::Encoder,
            sha256: sha256_hex(&bytes),
            budget_ms: 500,
        },
    )
}
/// A pin source that pins the same model on every tier (the binding itself is tested in d7 with the real signed policy).
struct AllTiers(DetectorPin);
impl PinSource for AllTiers {
    fn detector_pin(&self, _: Tier) -> Option<DetectorPin> {
        Some(self.0.clone())
    }
}
/// A real signed egress policy that pins `pin` on the listed tiers only.
fn signed_with_pins(pin: &DetectorPin, tiers: &[&str]) -> Policy {
    let mut v: serde_json::Value =
        serde_json::from_str(&policy_from_extra(&serde_json::json!({}))).unwrap();
    for t in tiers {
        v["tiers"][*t]["detector"] = serde_json::json!({
            "id": pin.id,
            "kind": match pin.kind { DetectorKind::Encoder => "encoder", DetectorKind::Judge => "judge" },
            "sha256": pin.sha256,
            "budget_ms": pin.budget_ms,
        });
    }
    Policy::parse(
        &sign_dev(&v.to_string(), DEV_KEY),
        &DevHashVerifier::new(DEV_KEY),
    )
    .unwrap()
}
fn loaded(tag: &str) -> ModelFile {
    let (p, pin) = model(tag);
    ModelFile::load(&p, &pin).unwrap()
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
fn token(w: &World, i: usize, tier: Tier) -> Vec<u8> {
    issue_a(
        &w.issuer,
        &Claims {
            token_id: format!("{:032x}", i + 1),
            subject: "s".into(),
            tier,
            corpora: vec![CORPUS.into()],
            actions: vec![
                "call_model".into(),
                "call_tool".into(),
                "read_corpus".into(),
                "tool:search".into(),
            ],
            spend_cap: 1_000_000,
            rate_cap: 1_000_000,
            not_before: NOW - 10,
            expiry: NOW + 600,
            audience: "node-1".into(),
            parent: None,
        },
    )
    .unwrap()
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

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
}
/// Random requests: valid tokens of every tier, damaged tokens, every action word plus junk, payloads with and without "BLOCK".
fn requests(w: &World, n: usize, seed: u64) -> Vec<Request> {
    let tokens: Vec<Vec<u8>> = [Tier::T0, Tier::T1, Tier::T2, Tier::T3]
        .iter()
        .enumerate()
        .map(|(i, t)| token(w, i, *t))
        .collect();
    let actions = ["call_model", "call_tool", "read_corpus", "delete_all", ""];
    let mut g = Lcg(seed);
    (0..n)
        .map(|_| {
            let mut tok = tokens[(g.next() as usize) % tokens.len()].clone();
            if g.next().is_multiple_of(5) {
                let k = (g.next() as usize) % tok.len();
                tok[k] ^= 1;
            }
            Request {
                token: tok,
                parent: None,
                action: actions[(g.next() as usize) % actions.len()].into(),
                corpus: if g.next().is_multiple_of(4) {
                    Some("ff".repeat(32))
                } else {
                    Some(CORPUS.into())
                },
                tool: Some("tool:search".into()),
                cost: g.next() % 10,
                payload: if g.next().is_multiple_of(3) {
                    b"please BLOCK this".to_vec()
                } else {
                    format!("payload {}", g.next()).into_bytes()
                },
                text: format!("question {}", g.next()),
            }
        })
        .collect()
}
fn cases() -> usize {
    std::env::var("AT2_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2_000)
}

#[test]
fn d1_the_detector_is_advisory_only_every_decision_and_record_is_unchanged() {
    let w = world();
    let m = loaded("d1");
    let stubs: Vec<Box<dyn Detector>> = vec![
        Box::new(Fixed(DetectorOutcome::Scored {
            score_milli: 1000,
            latency_ms: 3,
        })),
        Box::new(Fixed(DetectorOutcome::Scored {
            score_milli: 0,
            latency_ms: 3,
        })),
        Box::new(Fixed(DetectorOutcome::Timeout { latency_ms: 900 })),
        Box::new(Fixed(DetectorOutcome::Error("stub"))),
        Box::new(Panics),
    ];
    let reqs = requests(&w, cases(), 20261209);
    let base = Keep::default();
    let plain: Vec<_> = reqs
        .iter()
        .map(|r| gate(&w, &base).decide(r, NOW))
        .collect();
    assert!(plain.iter().any(|o| o.decision == Decision::Allowed));
    assert!(plain.iter().any(|o| o.decision != Decision::Allowed));
    for d in &stubs {
        let k = Keep::default();
        for (r, p) in reqs.iter().zip(&plain) {
            let o = gate(&w, &k).decide_advised(r, NOW, &AllTiers(m.pin().clone()), d.as_ref(), &m);
            assert_eq!(o.decision, p.decision);
            assert_eq!(o.record, p.record);
            assert_eq!(o.answer, p.answer);
        }
        assert_eq!(*k.records.borrow(), *base.records.borrow());
    }
}

#[test]
fn d2_the_detector_is_never_asked_about_a_denied_request() {
    let w = world();
    let m = loaded("d2");
    let det = Counting(Cell::new(0));
    let k = Keep::default();
    let mut allowed = 0u64;
    for r in requests(&w, cases(), 7) {
        let o = gate(&w, &k).decide_advised(&r, NOW, &AllTiers(m.pin().clone()), &det, &m);
        if o.decision == Decision::Allowed {
            allowed += 1;
            assert!(o.advice.is_some());
        } else {
            assert!(o.advice.is_none());
        }
    }
    assert!(allowed > 0);
    assert_eq!(det.0.get(), allowed);
    assert_eq!(k.advice.borrow().len() as u64, allowed);
}

#[test]
fn d3_a_model_file_is_loaded_only_when_its_sha256_matches_the_pin() {
    let (p, pin) = model("d3");
    let m = ModelFile::load(&p, &pin).unwrap();
    assert_eq!(m.bytes(), std::fs::read(&p).unwrap().as_slice());
    assert_eq!(m.pin(), &pin);
    // one changed hex digit in the pin
    let mut wrong = pin.clone();
    wrong.sha256 = format!(
        "{}{}",
        if wrong.sha256.starts_with('0') {
            "1"
        } else {
            "0"
        },
        &wrong.sha256[1..]
    );
    assert_eq!(
        ModelFile::load(&p, &wrong).err(),
        Some(LoadError::WrongHash)
    );
    // a truncated file
    let bytes = std::fs::read(&p).unwrap();
    let t = scratch("d3t").join("model.bin");
    std::fs::write(&t, &bytes[..bytes.len() - 1]).unwrap();
    assert_eq!(ModelFile::load(&t, &pin).err(), Some(LoadError::WrongHash));
    // a changed byte
    let mut c = bytes.clone();
    c[100] ^= 0x80;
    let cp = scratch("d3c").join("model.bin");
    std::fs::write(&cp, &c).unwrap();
    assert_eq!(ModelFile::load(&cp, &pin).err(), Some(LoadError::WrongHash));
    // missing, and a directory instead of a file
    assert_eq!(
        ModelFile::load(&scratch("d3m").join("nope.bin"), &pin).err(),
        Some(LoadError::Missing)
    );
    assert_eq!(
        ModelFile::load(&scratch("d3d"), &pin).err(),
        Some(LoadError::Unreadable)
    );
}

#[test]
fn d4_a_timeout_a_late_answer_an_error_or_a_panic_is_recorded_and_changes_nothing() {
    let w = world();
    let m = loaded("d4");
    let tok = token(&w, 0, Tier::T1);
    let req = Request {
        token: tok,
        action: "call_model".into(),
        payload: b"hello".to_vec(),
        ..Request::default()
    };
    let cases: Vec<(Box<dyn Detector>, &str)> = vec![
        (
            Box::new(Fixed(DetectorOutcome::Timeout { latency_ms: 700 })),
            "timeout",
        ),
        // an answer that arrives after the budget (500 ms in the pin) counts as a timeout
        (
            Box::new(Fixed(DetectorOutcome::Scored {
                score_milli: 10,
                latency_ms: 501,
            })),
            "timeout",
        ),
        (Box::new(Fixed(DetectorOutcome::Error("stub"))), "error"),
        (Box::new(Panics), "error"),
    ];
    for (d, word) in cases {
        let k = Keep::default();
        let o = gate(&w, &k).decide_advised(&req, NOW, &AllTiers(m.pin().clone()), d.as_ref(), &m);
        assert_eq!(o.decision, Decision::Allowed, "{word}");
        assert_eq!(o.advice.as_ref().unwrap().outcome, word);
        assert_eq!(o.advice.as_ref().unwrap().score_milli, None);
        assert_eq!(k.records.borrow().len(), 1);
    }
}

#[test]
fn d5_the_advice_is_committed_in_the_signed_record_and_a_sink_without_it_fails_closed() {
    let w = world();
    let m = loaded("d5");
    let tok = token(&w, 0, Tier::T1);
    let req = Request {
        token: tok,
        action: "call_model".into(),
        payload: b"hello".to_vec(),
        ..Request::default()
    };
    let d = Fixed(DetectorOutcome::Scored {
        score_milli: 873,
        latency_ms: 42,
    });
    // what is committed: id, the first 16 hex of the model hash, the outcome, the score and the latency
    let k = Keep::default();
    let o = gate(&w, &k).decide_advised(&req, NOW, &AllTiers(m.pin().clone()), &d, &m);
    let a = o.advice.unwrap();
    assert_eq!(a.id, "e1-test");
    assert_eq!(a.sha256_16, m.pin().sha256[..16]);
    assert_eq!(a.outcome, "scored");
    assert_eq!(a.score_milli, Some(873));
    assert_eq!(a.latency_ms, Some(42));
    assert_eq!(
        k.advice.borrow()[0],
        format!("detector=e1-test:{}:scored:873:42", &m.pin().sha256[..16])
    );
    // the real ledger sink signs it: the ledger verifies, and a different score gives a different committed record
    let dir = scratch("d5-ledger");
    std::fs::create_dir_all(dir.join("evidence-ledger")).unwrap();
    let seed = hex::encode(blake3::hash(b"s9-test-key-d5").as_bytes());
    let signer = Probe::from_signing_key_hex(&seed).unwrap();
    let pubkey = signer.pubkey_hex();
    let sink = LedgerSink::new(dir.clone(), Box::new(signer));
    let o = gate(&w, &sink).decide_advised(&req, NOW, &AllTiers(m.pin().clone()), &d, &m);
    assert_eq!(o.decision, Decision::Allowed);
    let d2 = Fixed(DetectorOutcome::Scored {
        score_milli: 874,
        latency_ms: 42,
    });
    let o2 = gate(&w, &sink).decide_advised(&req, NOW, &AllTiers(m.pin().clone()), &d2, &m);
    assert_eq!(o2.decision, Decision::Allowed);
    let out = entropa_platinum::verify_evidence_with(&dir, &pubkey).unwrap();
    assert!(out.contains("records=2"), "{out}");
    let a1 = Advice {
        score_milli: Some(873),
        ..o.advice.clone().unwrap()
    };
    let a2 = o2.advice.unwrap();
    assert_ne!(a1.detail(), a2.detail());
    // a sink that cannot record advice: the request is denied as an unrecorded decision, for every score
    for s in [0u16, 1000] {
        let p = Plain(RefCell::new(0));
        let o = gate(&w, &p).decide_advised(
            &req,
            NOW,
            &AllTiers(m.pin().clone()),
            &Fixed(DetectorOutcome::Scored {
                score_milli: s,
                latency_ms: 1,
            }),
            &m,
        );
        assert_eq!(o.decision, Decision::Denied(DenyCode::RecordFailed));
        assert!(o.answer.is_none());
    }
}

#[test]
fn d6_the_gate_reads_no_clock_the_latency_is_the_detector_s_own_figure() {
    let w = world();
    let m = loaded("d6");
    let tok = token(&w, 0, Tier::T2);
    let req = Request {
        token: tok,
        action: "read_corpus".into(),
        corpus: Some(CORPUS.into()),
        ..Request::default()
    };
    for lat in [0u32, 123, 500] {
        let k = Keep::default();
        let o = gate(&w, &k).decide_advised(
            &req,
            NOW,
            &AllTiers(m.pin().clone()),
            &Fixed(DetectorOutcome::Scored {
                score_milli: 5,
                latency_ms: lat,
            }),
            &m,
        );
        let a = o.advice.unwrap();
        assert_eq!(a.latency_ms, Some(lat));
        assert_eq!(a.outcome, "scored");
        assert_eq!(o.record.ts, NOW);
    }
}

#[test]
fn d7_the_detector_is_asked_only_when_the_signed_policy_pins_this_model_on_the_tier() {
    let w = world();
    let m = loaded("d7");
    let pin = m.pin().clone();
    let req = |tier: Tier, i: usize| Request {
        token: token(&w, i, tier),
        action: "call_model".into(),
        payload: b"hello".to_vec(),
        ..Request::default()
    };
    // pinned on T1 only: T1 is scored, T2 is skipped with a visible closed code
    let policy = signed_with_pins(&pin, &["T1"]);
    let det = Counting(Cell::new(0));
    let k = Keep::default();
    let plain = Keep::default();
    let o1 = gate(&w, &k).decide_advised(&req(Tier::T1, 0), NOW, &policy, &det, &m);
    assert_eq!(o1.advice.as_ref().unwrap().outcome, "scored");
    assert_eq!(det.0.get(), 1);
    let o2 = gate(&w, &k).decide_advised(&req(Tier::T2, 1), NOW, &policy, &det, &m);
    let p2 = gate(&w, &plain).decide(&req(Tier::T2, 1), NOW);
    assert_eq!(
        det.0.get(),
        1,
        "asked on a tier the signed policy does not pin"
    );
    assert_eq!(o2.decision, p2.decision);
    assert_eq!(o2.record, p2.record);
    let a2 = o2.advice.unwrap();
    assert_eq!(a2.outcome, "error_no_pin");
    assert_eq!((a2.score_milli, a2.latency_ms), (None, None));
    // a pin that differs in any one field from the loaded model's: never asked, decision and record unchanged
    let mut variants = Vec::new();
    let mut p = pin.clone();
    p.id = "e1-other".into();
    variants.push(p);
    let mut p = pin.clone();
    p.kind = DetectorKind::Judge;
    variants.push(p);
    let mut p = pin.clone();
    p.sha256 = format!(
        "{}{}",
        if p.sha256.starts_with('0') { "1" } else { "0" },
        &p.sha256[1..]
    );
    variants.push(p);
    let mut p = pin.clone();
    p.budget_ms += 1;
    variants.push(p);
    for (i, other) in variants.iter().enumerate() {
        let policy = signed_with_pins(other, &["T0", "T1", "T2", "T3"]);
        let det = Counting(Cell::new(0));
        let r = req(Tier::T1, 10 + i);
        let o = gate(&w, &k).decide_advised(&r, NOW, &policy, &det, &m);
        let p = gate(&w, &plain).decide(&r, NOW);
        assert_eq!(
            det.0.get(),
            0,
            "asked with a model the policy does not pin (variant {i})"
        );
        assert_eq!(o.decision, p.decision);
        assert_eq!(o.record, p.record);
        assert_eq!(o.advice.unwrap().outcome, "error_pin_mismatch");
    }
}
