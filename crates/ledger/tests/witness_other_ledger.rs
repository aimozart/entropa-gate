//! A witness statement that names another ledger than the bundle does not count for it. Fixed seeds; synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_core::anchor::sign_v3;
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

fn verifies(b: &str) -> Result<BundleReport, String> {
    verify_bundle(b).map_err(|e| format!("{e:?}"))
}

struct First(std::sync::Mutex<Option<(u64, [u8; 32])>>);
impl entropa_witness::StateStore for First {
    fn get(
        &self,
        _: &str,
    ) -> Result<Option<(entropa_witness::State, String)>, entropa_witness::StoreError> {
        Ok(None)
    }
    fn compare_and_swap(
        &self,
        _: &str,
        _: Option<&str>,
        new: &entropa_witness::State,
    ) -> Result<(), entropa_witness::StoreError> {
        *self.0.lock().unwrap() = Some((new.size as u64, new.root));
        Ok(())
    }
    fn record_equivocation(&self, _: &str, _: &str) -> Result<(), entropa_witness::StoreError> {
        Ok(())
    }
}

#[test]
fn bw1_a_statement_for_another_ledger_is_refused() {
    let (g, recs, ts) = generated();
    let n = recs.len();
    let line = |log: &Hash| {
        sign_v3(
            &log_key(),
            log,
            "decisions",
            1,
            &[0; 32],
            &root(&recs, n),
            n,
            ts,
        )
        .unwrap()
    };
    let s = ledger(
        "bw1",
        &recs,
        &[serde_json::to_string(&line(&LOG)).unwrap()],
        Some((&LOG, "decisions")),
    );
    let out = g.export_bundle(&s).unwrap();
    assert!(verifies(&out).is_ok(), "control: {:?}", verifies(&out));

    // the witness key of the bundle's actors signs a statement for another ledger with the same records
    let keys = Keys::from_seed(SEED).unwrap();
    let witness_key =
        Probe::from_signing_key_hex(&keys.probe(Handle::WitnessAzure).unwrap().signing_key_hex())
            .unwrap();
    let pk = log_key().pubkey_hex();
    let id = entropa_witness::log_id_for(&pk);
    let config = entropa_witness::LogConfig {
        log_id: id.clone(),
        pubkey_hex: pk,
        allow_first: true,
    };
    let w = entropa_witness::Witness::new(vec![config], First(Default::default()), witness_key)
        .unwrap()
        .with_v3_ledgers(&id, &[hex::encode(OTHER)])
        .unwrap();
    let body = json!({"v": 2, "log_id": id, "checkpoint": line(&OTHER), "consistency": []});
    let statement = w.cosign(&body.to_string(), ts).unwrap();

    let mut v: Value = serde_json::from_str(&out).unwrap();
    v["witnesses"] = json!([statement]);
    let r = verifies(&v.to_string());
    assert!(r.is_err(), "counted as a witness of this ledger: {r:?}");
}
