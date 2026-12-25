//! A static bundle carries each checkpoint in its own version (v1, v2 or v3, by key set) and the verifier checks each under
//! its version, with the store's rules: nothing older after a newer version, the counter moves by one and the chain link is
//! the previous chain digest, and every v3 checkpoint names the ledger the bundle names. Every refusal case first shows the
//! unbroken bundle verifies, so no case passes for another reason. Fixed seeds; synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_core::anchor::{sign_v2, sign_v3, CheckpointV2};
use entropa_core::merkle::{self, Hash};
use entropa_core::pqc::Probe;
use entropa_ledger::*;
use serde_json::{json, Value};
use std::path::PathBuf;

const SEED: u64 = 21;
const LOG: Hash = [0x3c; 32];
const OTHER: Hash = [0x4d; 32];

fn log_key() -> Probe {
    let k = Keys::from_seed(SEED).unwrap();
    Probe::from_signing_key_hex(&k.probe(Handle::LogSigner).unwrap().signing_key_hex()).unwrap()
}
static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn dir(tag: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "b5-bundle-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The generator, its records and the time of its newest checkpoint.
fn generated() -> (Generator, Vec<Vec<u8>>, u64) {
    let mut g = generator(SEED);
    let mut s = MemoryStore::default();
    g.run(&mut s, scenarios(2), START).unwrap();
    let recs = (0..s.len()).map(|i| s.record(i).unwrap()).collect();
    let ts = s.checkpoints().last().unwrap().timestamp;
    (g, recs, ts)
}
fn root(recs: &[Vec<u8>], n: usize) -> Hash {
    merkle::root(
        &recs[..n]
            .iter()
            .map(|r| merkle::leaf_hash(r))
            .collect::<Vec<_>>(),
    )
    .unwrap()
}

/// A file ledger holding `recs`, these checkpoint lines and (for v3) its header.
fn ledger(
    tag: &str,
    recs: &[Vec<u8>],
    lines: &[String],
    header: Option<(&Hash, &str)>,
) -> FileStore {
    let d = dir(tag);
    {
        let mut s = FileStore::open(&d).unwrap();
        for r in recs {
            s.append(r).unwrap();
        }
    }
    let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
    std::fs::write(d.join("checkpoints.log"), text).unwrap();
    if let Some((log, role)) = header {
        std::fs::write(
            d.join("ledger.id"),
            format!(
                r#"{{"log_id":"{}","role":"{role}","format":3}}"#,
                hex::encode(log)
            ),
        )
        .unwrap();
    }
    FileStore::open_read_only(&d).unwrap()
}

/// Two v2 checkpoints: over the first half of the records, then over all of them.
fn two_v2(recs: &[Vec<u8>], ts: u64) -> (CheckpointV2, CheckpointV2) {
    let (h, n) = (recs.len() / 2, recs.len());
    let a = sign_v2(&log_key(), 1, &[0; 32], &root(recs, h), h, ts).unwrap();
    let b = sign_v2(&log_key(), 2, &a.chain_digest(), &root(recs, n), n, ts).unwrap();
    (a, b)
}
/// The checkpoint lines as the store writes them.
macro_rules! lines {
    ($($c:expr),*) => { vec![$(serde_json::to_string($c).unwrap()),*] };
}
fn verifies(b: &str) -> Result<BundleReport, String> {
    verify_bundle(b).map_err(|e| format!("{e:?}"))
}
fn edited(b: &str, f: impl FnOnce(&mut Value)) -> String {
    let mut v: Value = serde_json::from_str(b).unwrap();
    f(&mut v);
    v.to_string()
}

#[test]
fn b2_a_bundle_of_v1_checkpoints_is_still_written_in_version_1() {
    let (g, recs, _) = generated();
    let mut s = MemoryStore::default();
    let mut g2 = generator(SEED);
    g2.run(&mut s, scenarios(2), START).unwrap();
    assert_eq!(s.len(), recs.len());
    let b: Value = serde_json::from_str(&g.export_bundle(&s).unwrap()).unwrap();
    assert_eq!(b["v"], 1);
}

#[test]
fn b2b_a_bundle_with_v2_checkpoints_is_version_2_and_verifies() {
    let (g, recs, ts) = generated();
    let (a, b) = two_v2(&recs, ts);
    let s = ledger("b2b", &recs, &lines!(&a, &b), None);
    let out = g.export_bundle(&s).unwrap();
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["v"], 2, "{}", v["v"]);
    assert_eq!(v["checkpoints"][1]["counter"], 2);
    assert!(verifies(&out).is_ok(), "{:?}", verifies(&out));
}

#[test]
fn b3_a_bundle_of_a_v3_ledger_verifies_and_names_its_ledger() {
    let (g, recs, ts) = generated();
    let n = recs.len();
    let c = sign_v3(
        &log_key(),
        &LOG,
        "decisions",
        1,
        &[0; 32],
        &root(&recs, n),
        n,
        ts,
    )
    .unwrap();
    let s = ledger("b3", &recs, &lines!(&c), Some((&LOG, "decisions")));
    let out = g.export_bundle(&s).unwrap();
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["log"]["ledger_id"], hex::encode(LOG), "{}", v["log"]);
    assert_eq!(v["log"]["role"], "decisions", "{}", v["log"]);
    assert!(verifies(&out).is_ok(), "{:?}", verifies(&out));
}

#[test]
fn b4_a_v3_bundle_that_names_another_ledger_or_role_is_refused() {
    let (g, recs, ts) = generated();
    let n = recs.len();
    let c = sign_v3(
        &log_key(),
        &LOG,
        "decisions",
        1,
        &[0; 32],
        &root(&recs, n),
        n,
        ts,
    )
    .unwrap();
    let out = g
        .export_bundle(&ledger("b4", &recs, &lines!(&c), Some((&LOG, "decisions"))))
        .unwrap();
    assert!(
        verifies(&out).is_ok(),
        "the unbroken bundle: {:?}",
        verifies(&out)
    );
    for (k, val) in [
        ("ledger_id", json!(hex::encode(OTHER))),
        ("role", json!("evidence")),
    ] {
        let bad = edited(&out, |v| v["log"][k] = val);
        assert!(verifies(&bad).is_err(), "{k}");
    }
}

#[test]
fn b5_a_v1_checkpoint_after_a_v2_one_in_a_bundle_is_refused() {
    let (g, recs, ts) = generated();
    let (a, b) = two_v2(&recs, ts);
    let out = g
        .export_bundle(&ledger("b5", &recs, &lines!(&a, &b), None))
        .unwrap();
    assert!(
        verifies(&out).is_ok(),
        "the unbroken bundle: {:?}",
        verifies(&out)
    );
    // the last checkpoint as a correctly signed v1 checkpoint of the same state
    let mut log = entropa_core::transparency_log::TransparencyLog::new();
    for r in &recs {
        log.append(r);
    }
    let v1 = serde_json::to_value(log.checkpoint(&log_key(), ts)).unwrap();
    let bad = edited(&out, |v| {
        v["checkpoints"][1] = v1.clone();
        v["head"] = v1;
    });
    assert!(verifies(&bad).is_err());
}

#[test]
fn b6_a_counter_gap_or_a_broken_chain_link_in_a_bundle_is_refused() {
    let (g, recs, ts) = generated();
    let (a, b) = two_v2(&recs, ts);
    let out = g
        .export_bundle(&ledger("b6", &recs, &lines!(&a, &b), None))
        .unwrap();
    assert!(
        verifies(&out).is_ok(),
        "the unbroken bundle: {:?}",
        verifies(&out)
    );
    let n = recs.len();
    for (counter, prev) in [(3, a.chain_digest()), (2, [9u8; 32])] {
        // correctly signed, but not the next link of the chain
        let c = serde_json::to_value(
            sign_v2(&log_key(), counter, &prev, &root(&recs, n), n, ts).unwrap(),
        )
        .unwrap();
        let bad = edited(&out, |v| {
            v["checkpoints"][1] = c.clone();
            v["head"] = c;
        });
        assert!(verifies(&bad).is_err(), "counter {counter}");
    }
}

#[test]
fn b7_a_version_2_bundle_must_still_be_synthetic() {
    let (g, recs, ts) = generated();
    let (a, b) = two_v2(&recs, ts);
    let out = g
        .export_bundle(&ledger("b7", &recs, &lines!(&a, &b), None))
        .unwrap();
    assert!(
        verifies(&out).is_ok(),
        "the unbroken bundle: {:?}",
        verifies(&out)
    );
    assert!(verifies(&edited(&out, |v| v["synthetic"] = json!(false))).is_err());
}
