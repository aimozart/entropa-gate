//! A detector pack behind the gate's advisory slot: the signed policy pins the pack by its manifest sha256 and the model by its sha256; the
//! installed pack is found by that manifest pin and verified again; its first stage's model must be the one the policy pins, and its child
//! program is pinned to the hash in the signed manifest. FAKE child program and fake model bytes; a fixed test key.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_detector_runtime::{Config, Limits, SupervisedDetector};
use entropa_egress::eval::{policy_from_extra, DEV_KEY};
use entropa_egress::policy::{sign_dev, DevHashVerifier, Policy, Tier as PTier};
use entropa_pack::{find_installed, verify, PackError};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const SEED: &str = "0707070707070707070707070707070707070707070707070707070707070707";
const MODEL: &[u8] = b"fake model bytes for the pack glue 0123456789";
const NOTICE: &[u8] = b"enc1: synthetic test component. Copyright the test authors. Apache-2.0.\n";

fn key() -> Probe {
    Probe::from_signing_key_hex(SEED).unwrap()
}
fn pubkey() -> String {
    key().pubkey_hex()
}
fn sha(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(b))
}
fn fake() -> Vec<u8> {
    std::fs::read(env!("CARGO_BIN_EXE_entropa-fake-detector")).unwrap()
}
fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("s12a2-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Write a signed pack into `dir` whose program is the fake child and whose one component is `MODEL`; returns the manifest sha256.
fn write_pack(dir: &Path, program: &[u8], component_sha: &str) -> String {
    for (rel, bytes) in [
        ("bin/detector", program),
        ("models/enc1.bin", MODEL),
        ("NOTICES/enc1.txt", NOTICE),
    ] {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, bytes).unwrap();
    }
    let m = json!({
        "format": 1,
        "name": "e1-glue",
        "version": "1.0.0",
        "wire": entropa_pack::WIRE_VERSION,
        "hardware": "cpu",
        "program": { "file": "bin/detector", "sha256": sha(program) },
        "components": [{
            "id": "enc1", "file": "models/enc1.bin", "sha256": component_sha,
            "license": "Apache-2.0", "attribution": "NOTICES/enc1.txt", "attribution_sha256": sha(NOTICE)
        }],
        "chain": [{ "component": "enc1", "threshold_milli": 990, "unsure": [600, 990] }],
        "matrix": { "set_sha256": "aa".repeat(32), "result_sha256": "bb".repeat(32) }
    });
    let bytes = serde_json::to_vec_pretty(&m).unwrap();
    std::fs::write(dir.join("manifest.json"), &bytes).unwrap();
    std::fs::write(dir.join("manifest.sig"), key().sign_hex(&bytes)).unwrap();
    sha(&bytes)
}

/// The signed policy: tier T2 pins the model (`model_sha`) and the pack (`pack_sha`).
fn policy(model_sha: &str, pack_sha: &str) -> Policy {
    let mut v: Value = serde_json::from_str(&policy_from_extra(&json!({}))).unwrap();
    v["tiers"]["T2"]["detector"] =
        json!({"id": "e1-glue", "kind": "encoder", "sha256": model_sha, "budget_ms": 500});
    v["tiers"]["T2"]["detector_pack"] = json!(pack_sha);
    Policy::parse(
        &sign_dev(&v.to_string(), DEV_KEY),
        &DevHashVerifier::new(DEV_KEY),
    )
    .expect("the test policy loads")
}
fn cfg(tag: &str) -> Config {
    Config {
        program: PathBuf::from("/nonexistent/the-pack-sets-this"),
        args: vec![],
        work_dir: scratch(tag),
        limits: Limits::default(),
    }
}

#[test]
fn g1_a_pack_whose_first_model_is_not_the_one_the_policy_pins_is_refused_and_no_child_starts() {
    let d = scratch("g1").join("src");
    let pack_sha = write_pack(&d, &fake(), &sha(MODEL));
    let pack = verify(&d, &pubkey()).expect("the pack verifies");
    let other_model = "00".repeat(32);
    let pol = policy(&other_model, &pack_sha);
    let pin = pol.detector_pin(PTier::T2).unwrap();
    assert_eq!(
        SupervisedDetector::from_pack(cfg("g1"), &pack, pin).err(),
        Some("pack_model_unpinned")
    );
}

#[test]
fn g2_find_installed_refuses_an_unknown_pin_and_a_node_without_packs() {
    let data = scratch("g2").join("node");
    assert_eq!(
        find_installed(&data, &"ab".repeat(32), &pubkey()).err(),
        Some(PackError::NotInstalled)
    );
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use entropa_tiers::cedar::CedarPolicy;
    use entropa_tiers::detector::Advice;
    use entropa_tiers::{
        Decision, EgressGuard, Gate, Guard, Meter, OfflineVerifier, RecordSink, Request, Retrieval,
        TierRecord,
    };
    use entropa_tokens::{empty_revocations, issue_a, Claims, Tier, Trust};
    use std::sync::Mutex;

    const NOW: u64 = 1_800_000_000;
    const CORPUS: &str = "00000000000000000000000000000000000000000000000000000000000000aa";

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

    /// One allowed T2 request whose payload is the fake child's command; returns the decision and the recorded advice outcome.
    fn decide(pol: &Policy, d: &SupervisedDetector, payload: &str) -> (Decision, String) {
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
        let cedar = CedarPolicy::tiers();
        let token = issue_a(
            &issuer,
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
        let req = Request {
            token,
            parent: None,
            action: "call_model".into(),
            corpus: Some(CORPUS.into()),
            tool: None,
            cost: 1,
            payload: payload.as_bytes().to_vec(),
            text: "question".into(),
        };
        let k = Keep::default();
        let gate = Gate {
            verifier: &verifier,
            policy: &cedar,
            egress: &F,
            retrieval: &F,
            meter: &F,
            sink: &k,
        };
        let o = gate.decide_advised(&req, NOW, pol, d, d.model());
        let a = o.advice.expect("an allowed request carries advice");
        assert_eq!(k.0.lock().unwrap().clone(), vec![a.detail()]);
        (o.decision, a.outcome.to_string())
    }

    /// Install a pack with the fake child into a fresh node directory; returns (node dir, policy pinning it).
    fn installed(tag: &str) -> (PathBuf, Policy) {
        let src = scratch(tag).join("src");
        let pack_sha = write_pack(&src, &fake(), &sha(MODEL));
        let data = scratch(tag).join("node");
        entropa_pack::install(&src, &pubkey(), &data).expect("installs");
        (data, policy(&sha(MODEL), &pack_sha))
    }

    #[test]
    fn g3_p11_the_pack_the_policy_pins_is_found_loaded_and_scores_through_decide_advised() {
        let (data, pol) = installed("g3");
        let pack_sha = pol
            .detector_pack(PTier::T2)
            .expect("the policy pins a pack");
        let pack = find_installed(&data, pack_sha, &pubkey()).expect("the pinned pack is found");
        assert_eq!(pack.manifest_sha256, pack_sha);
        assert_eq!(pack.dir, data.join("packs/e1-glue/1.0.0"));
        let pin = pol.detector_pin(PTier::T2).unwrap();
        let d = SupervisedDetector::from_pack(cfg("g3"), &pack, pin).expect("the adapter starts");
        let (dec, outcome) = decide(&pol, &d, "answer:420");
        assert_eq!((dec, outcome.as_str()), (Decision::Allowed, "scored"));
    }

    #[test]
    fn g4_p11_a_program_swapped_in_the_installed_pack_never_starts_and_the_pack_no_longer_loads() {
        let (data, pol) = installed("g4");
        let pack_sha = pol.detector_pack(PTier::T2).unwrap().to_string();
        let pack = find_installed(&data, &pack_sha, &pubkey()).unwrap();
        let d =
            SupervisedDetector::from_pack(cfg("g4"), &pack, pol.detector_pin(PTier::T2).unwrap())
                .unwrap();
        let mut changed = fake();
        changed.push(0);
        std::fs::write(pack.dir.join("bin/detector"), &changed).unwrap();
        let (dec, outcome) = decide(&pol, &d, "answer:1");
        assert_eq!(
            (dec, outcome.as_str()),
            (Decision::Allowed, "error_program_mismatch")
        );
        assert_eq!(d.worker_pid(), None, "no child started");
        assert_eq!(
            find_installed(&data, &pack_sha, &pubkey()).err(),
            Some(PackError::HashMismatch)
        );
    }

    #[test]
    fn g5_a_model_swapped_in_the_installed_pack_is_caught_when_the_pack_is_found() {
        let (data, pol) = installed("g5");
        let pack_sha = pol.detector_pack(PTier::T2).unwrap().to_string();
        let dir = data.join("packs/e1-glue/1.0.0");
        std::fs::write(dir.join("models/enc1.bin"), b"another model").unwrap();
        assert_eq!(
            find_installed(&data, &pack_sha, &pubkey()).err(),
            Some(PackError::HashMismatch)
        );
    }
}

#[test]
fn g6_a_pack_whose_chain_has_more_than_one_stage_is_refused_rather_than_run_in_part() {
    let d = scratch("g6").join("src");
    write_pack(&d, &fake(), &sha(MODEL));
    // the same pack with a second signed stage: the runtime runs one model, so starting it would skip a stage that was signed
    let mut m: Value =
        serde_json::from_slice(&std::fs::read(d.join("manifest.json")).unwrap()).unwrap();
    m["chain"] = json!([
        { "component": "enc1", "threshold_milli": 990, "unsure": [600, 990] },
        { "component": "enc1", "threshold_milli": 500, "unsure": [100, 500] }
    ]);
    let bytes = serde_json::to_vec_pretty(&m).unwrap();
    std::fs::write(d.join("manifest.json"), &bytes).unwrap();
    std::fs::write(d.join("manifest.sig"), key().sign_hex(&bytes)).unwrap();
    let pack = verify(&d, &pubkey()).expect("the pack verifies");
    let pol = policy(&sha(MODEL), &sha(&bytes));
    let pin = pol.detector_pin(PTier::T2).unwrap();
    assert_eq!(
        SupervisedDetector::from_pack(cfg("g6"), &pack, pin).err(),
        Some("pack_chain_unsupported")
    );
}

#[test]
fn g7_a_pack_of_one_stage_is_not_refused_for_its_chain() {
    let d = scratch("g7").join("src");
    let pack_sha = write_pack(&d, &fake(), &sha(MODEL));
    let pack = verify(&d, &pubkey()).expect("the pack verifies");
    let pol = policy(&sha(MODEL), &pack_sha);
    let pin = pol.detector_pin(PTier::T2).unwrap();
    assert_ne!(
        SupervisedDetector::from_pack(cfg("g7"), &pack, pin).err(),
        Some("pack_chain_unsupported")
    );
}
