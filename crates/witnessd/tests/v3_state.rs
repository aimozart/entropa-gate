//! The service's file store keeps the state of a v3 checkpoint, whose key names the ledger too. All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::anchor::sign_v3;
use entropa_core::Probe;
use entropa_witness::{log_id_for, LogConfig, Witness};
use entropa_witnessd::{app_with_ledgers, FileStateStore, WitnessConfig};
use serde_json::json;
use std::path::PathBuf;

#[test]
fn vs1_a_v3_checkpoint_is_cosigned_with_the_file_store() {
    let log = Probe::spawn();
    let id = log_id_for(&log.pubkey_hex());
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("v3-{}", std::process::id()));
    let config = LogConfig {
        log_id: id.clone(),
        pubkey_hex: log.pubkey_hex(),
        allow_first: true,
    };
    let w = Witness::new(
        vec![config],
        FileStateStore::open(&dir).unwrap(),
        Probe::spawn(),
    )
    .unwrap()
    .with_v3_ledgers(&id, &[hex::encode([7u8; 32])])
    .unwrap();
    let v3 = sign_v3(
        &log,
        &[7; 32],
        "decisions",
        1,
        &[0; 32],
        &[9; 32],
        1,
        1_700_000_000,
    )
    .unwrap();
    let body = json!({"v": 2, "log_id": id, "checkpoint": v3, "consistency": []}).to_string();
    let answer = w.cosign(&body, 1_700_000_000);
    assert!(answer.is_ok(), "{answer:?}");
}

#[test]
fn vs2_the_service_does_not_start_on_a_bad_ledger_list() {
    let key = Probe::spawn().pubkey_hex();
    for list in [
        vec!["07".to_string()],
        vec![],
        vec!["a".repeat(64), "a".repeat(64)],
    ] {
        let dir =
            PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("vl-{}", std::process::id()));
        let cfg = WitnessConfig {
            logs: vec![(key.clone(), true)],
        };
        let started = app_with_ledgers(
            cfg,
            vec![(key.clone(), list.clone())],
            FileStateStore::open(&dir).unwrap(),
            Box::new(Probe::spawn()),
        );
        assert!(started.is_err(), "{list:?}");
    }
}
