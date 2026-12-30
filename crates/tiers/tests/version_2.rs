//! The evidence writer writes version 1 records only: it goes on with no ledger that holds a version 2 record, says in its header that
//! it does, or has a folder as its lock. Synthetic data, test keys.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "../../ledger/tests/common/v2.rs"]
mod v2;
use entropa_core::Probe;
use entropa_ledger::header::RECORDS_2_HEADER;
use entropa_ledger::{
    evidence_fields, ControlCode, Decision, EvidenceRecord, Kind, LabelCode, ReasonCode,
    HOLDS_VERSION_2,
};
use entropa_tiers::append::IncrementalLedger;
use std::path::{Path, PathBuf};

fn key() -> Probe {
    Probe::from_signing_key_hex(&"3d".repeat(32)).unwrap()
}
fn dir(tag: &str) -> PathBuf {
    let of_this_run = &Probe::spawn().pubkey_hex()[..16];
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("version-2-{tag}-{of_this_run}"));
    std::fs::create_dir_all(d.join("evidence-ledger")).unwrap();
    d
}
fn append(d: &Path) -> Result<usize, String> {
    let fields = evidence_fields(&EvidenceRecord {
        kind: Kind::parse("evidence.policy").unwrap(),
        label: LabelCode::parse("policy_verdict").unwrap(),
        decision: Decision::Allow,
        reason: ReasonCode::parse("within_limits").unwrap(),
        control: ControlCode::parse("hitrust_01_access_control").unwrap(),
        total: 1,
        passed: 1,
        flagged: 0,
        detail: "synthetic",
        run_id: "r",
        ts: v2::TS,
        key_id: entropa_approvals::key_id(&key().pubkey_hex()),
    })
    .unwrap();
    IncrementalLedger::new(d.to_path_buf(), Box::new(key())).append_event(&fields)
}

#[test]
fn t1_no_evidence_is_written_after_version_2() {
    let k = key();
    let names = v2::record(&k, &v2::names(&k, "decisions", None, false));
    type Change = fn(&Path, &Probe, &[u8]);
    let cases: [(&str, Change); 3] = [
        ("record", |l, k, names| v2::put(l, k, &[names.to_vec()])),
        ("header", |l, _, _| {
            std::fs::write(l.join("ledger.id"), RECORDS_2_HEADER).unwrap()
        }),
        ("lock", |l, _, _| {
            std::fs::create_dir(l.join(".lock")).unwrap()
        }),
    ];
    for (what, change) in cases {
        let d = dir(what);
        let l = d.join("evidence-ledger");
        change(&l, &k, &names);
        let read = || std::fs::read(l.join("records.log")).unwrap_or_default();
        let before = read();
        let e = append(&d).expect_err(what);
        assert!(what == "lock" || e == HOLDS_VERSION_2, "{what}: {e}");
        assert_eq!(read(), before, "{what}");
    }
    let d = dir("control");
    assert_eq!(append(&d), Ok(0));
    assert_eq!(append(&d), Ok(1));
}
