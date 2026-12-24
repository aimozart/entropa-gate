//! The tiers incremental writer appends to the same ledger files as the store: a file it creates (the first record and the first
//! checkpoint) has its name made durable by a directory sync before the append is acknowledged, a failed directory sync refuses
//! the append, and appends to files that exist make no directory sync. No power-loss rig exists: the ledger's test seam records
//! the syncs. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_ledger::durable::seam;
use entropa_ledger::{
    evidence_fields, ControlCode, Decision, EventFields, EvidenceRecord, Kind, LabelCode,
    ReasonCode,
};
use entropa_tiers::append::IncrementalLedger;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn probe() -> Probe {
    Probe::from_signing_key_hex(&hex::encode([7u8; 32])).unwrap()
}
fn dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("tiers-dir-sync-{tag}-{}-{n}", std::process::id()));
    std::fs::create_dir_all(d.join("evidence-ledger")).unwrap();
    d
}
fn fields(i: u64) -> EventFields {
    let detail = format!("detail-{i}");
    let run = format!("{i:064x}");
    evidence_fields(&EvidenceRecord {
        kind: Kind::parse("evidence.policy").unwrap(),
        label: LabelCode::parse("policy_verdict").unwrap(),
        decision: Decision::Allow,
        reason: ReasonCode::parse("within_limits").unwrap(),
        control: ControlCode::parse("hitrust_01_access_control").unwrap(),
        total: 1,
        passed: 1,
        flagged: 0,
        detail: &detail,
        run_id: &run,
        ts: 1_800_000_000 + i,
        key_id: entropa_approvals::key_id(&probe().pubkey_hex()),
    })
    .unwrap()
}

#[test]
fn td1_the_first_append_makes_the_new_record_and_checkpoint_file_names_durable() {
    let d = dir("td1");
    let w = IncrementalLedger::new(d.clone(), Box::new(probe()));
    let c0 = seam::count();
    w.append_event(&fields(0)).unwrap();
    assert_eq!(
        seam::count() - c0,
        2,
        "records.log and checkpoints.log were created; each new name needs one directory sync"
    );
}

#[test]
fn td2_appends_to_existing_files_make_no_directory_sync() {
    let d = dir("td2");
    let w = IncrementalLedger::new(d.clone(), Box::new(probe()));
    w.append_event(&fields(0)).unwrap();
    let c0 = seam::count();
    for i in 1..20 {
        w.append_event(&fields(i)).unwrap();
    }
    assert_eq!(seam::count() - c0, 0);
}

#[test]
fn td3_a_failed_directory_sync_refuses_the_first_append() {
    let d = dir("td3");
    let w = IncrementalLedger::new(d.clone(), Box::new(probe()));
    seam::fail_next();
    assert!(
        w.append_event(&fields(0)).is_err(),
        "the first append was acknowledged though its file name may not be durable"
    );
}
