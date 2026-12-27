//! A signed checkpoint that is public, sent with a proof that proves nothing, must not use up the room kept for evidence of a
//! log that really shows two histories. All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::transparency_log::{Checkpoint, TransparencyLog};
use entropa_core::Probe;
use entropa_witness::{log_id_for, LogConfig, Witness, WitnessError};
use entropa_witnessd::FileStateStore;
use serde_json::json;

const NOW: u64 = 1_700_000_000;
const TS: u64 = 1_699_999_000;

fn checkpoint(key: &Probe, prefix: &str, n: usize) -> Checkpoint {
    let mut log = TransparencyLog::new();
    for i in 0..n {
        log.append(format!("{prefix}-{i}").as_bytes());
    }
    log.checkpoint(key, TS)
}

#[test]
fn ec1_junk_proofs_do_not_crowd_out_a_real_equivocation() {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "ec1-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let key = Probe::spawn();
    let id = log_id_for(&key.pubkey_hex());
    let witness = Witness::new(
        vec![LogConfig {
            log_id: id.clone(),
            pubkey_hex: key.pubkey_hex(),
            allow_first: true,
        }],
        FileStateStore::open(&dir).unwrap(),
        Probe::spawn(),
    )
    .unwrap();
    let body = |cp: &Checkpoint, proof: &[String]| {
        json!({"v": 1, "log_id": id, "checkpoint": cp, "consistency": proof}).to_string()
    };
    witness
        .cosign(&body(&checkpoint(&key, "rec", 8), &[]), NOW)
        .unwrap();

    // anyone can do this: an honest later checkpoint of the log, with a proof made of zeros
    let later = body(&checkpoint(&key, "rec", 12), &["00".repeat(32)]);
    for _ in 0..100 {
        assert!(matches!(
            witness.cosign(&later, NOW),
            Err(WitnessError::BadConsistency)
        ));
    }

    // the log then really does show a second history at the size the witness holds
    let fork = checkpoint(&key, "alt", 8);
    assert!(matches!(
        witness.cosign(&body(&fork, &[]), NOW),
        Err(WitnessError::Equivocation)
    ));
    let evidence =
        std::fs::read_to_string(dir.join(format!("{id}.equivocation.log"))).unwrap_or_default();
    assert!(
        evidence.contains(&hex::encode(fork.root)),
        "the second history was not recorded: {} lines of evidence, none of it this one",
        evidence.lines().count()
    );
}
