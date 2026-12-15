//! The evidence-ledger writer never writes a checkpoint the ledger reader would refuse: an event time above 2^53 - 1 (from a
//! wrong clock) is refused, nothing is written, and the ledger still opens and takes the next ordinary append. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_ledger::{
    evidence_fields, ControlCode, Decision, EventFields, EvidenceRecord, FileStore, Kind,
    LabelCode, LedgerStore, ReasonCode,
};
use entropa_tiers::append::IncrementalLedger;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn probe() -> Probe {
    Probe::from_signing_key_hex(&hex::encode([5u8; 32])).unwrap()
}
fn dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("tiers-wra-{tag}-{}-{n}", std::process::id()));
    std::fs::create_dir_all(d.join("evidence-ledger")).unwrap();
    d
}
fn fields(i: u64, ts: u64) -> EventFields {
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
        ts,
        key_id: entropa_approvals::key_id(&probe().pubkey_hex()),
    })
    .unwrap()
}

#[test]
fn w3_an_event_time_the_reader_would_refuse_is_not_written_by_the_evidence_writer() {
    for bad in [(1u64 << 53), u64::MAX] {
        let d = dir("w3");
        let w = IncrementalLedger::new(d.clone(), Box::new(probe()));
        w.append_event(&fields(0, 1_800_000_000)).unwrap();
        let r = w.append_event(&fields(1, bad));
        assert!(
            r.is_err(),
            "ts {bad} was written although the reader refuses it"
        );
        assert_eq!(
            w.append_event(&fields(2, 1_800_000_001)).unwrap(),
            1,
            "ts {bad}: the next append"
        );
        drop(w);
        let s = FileStore::open(&d.join("evidence-ledger"))
            .unwrap_or_else(|e| panic!("ts {bad}: the ledger no longer opens: {e:?}"));
        assert_eq!(
            s.len(),
            2,
            "ts {bad}: only the two ordinary records are kept"
        );
    }
}
