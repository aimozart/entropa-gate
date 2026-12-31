//! The stated limits of the tiers appender about the one record it may find after the last checkpoint (KNOWN-LIMITS): an event it
//! signed before with the same content and time is taken for a copy and refused; a single genuine event of its key is set
//! aside, wherever it came from. A change here changes that text. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_ledger::{
    evidence_fields, ControlCode, Decision, EventFields, EvidenceRecord, Kind, LabelCode,
    ReasonCode,
};
use entropa_tiers::append::{Failpoint, IncrementalLedger};
use std::path::{Path, PathBuf};

fn seed_probe(tag: &str) -> Probe {
    Probe::from_signing_key_hex(&hex::encode(
        blake3::hash(format!("tail-limits-{tag}").as_bytes()).as_bytes(),
    ))
    .unwrap()
}
fn dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |t| t.as_nanos());
    let d = std::env::temp_dir().join(format!("tail-limits-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(d.join("evidence-ledger")).unwrap();
    d
}
fn fields(i: u64, key_id: &str) -> EventFields {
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
        key_id: key_id.to_string(),
    })
    .unwrap()
}
fn key_id(tag: &str) -> String {
    entropa_approvals::key_id(&seed_probe(tag).pubkey_hex())
}
fn writer(d: &Path, tag: &str) -> IncrementalLedger {
    IncrementalLedger::new(d.to_path_buf(), Box::new(seed_probe(tag)))
}
fn files(d: &Path) -> (String, String) {
    let l = d.join("evidence-ledger");
    (
        std::fs::read_to_string(l.join("records.log")).unwrap(),
        std::fs::read_to_string(l.join("checkpoints.log")).unwrap(),
    )
}
/// Four events written by one writer, which is then dropped.
fn four(tag: &str) -> PathBuf {
    let d = dir(tag);
    let w = writer(&d, tag);
    for i in 0..4 {
        w.append_event(&fields(i, &key_id(tag))).unwrap();
    }
    d
}
fn verified(d: &Path, tag: &str) -> Result<String, String> {
    entropa_platinum::verify_evidence_with(d, &seed_probe(tag).pubkey_hex())
}
/// One more record line for `fields(n)`, without its checkpoint.
fn stopped(d: &Path, tag: &str, n: u64) {
    let w = writer(d, tag).with_failpoint(Failpoint::AfterRecord);
    assert!(w.append_event(&fields(n, &key_id(tag))).is_err());
}

#[test]
fn tl1_the_same_event_again_with_its_writer_stopped_is_refused() {
    let d = four("tl1");
    stopped(&d, "tl1", 2);
    let before = files(&d);
    let e = writer(&d, "tl1").repair().unwrap_err();
    assert!(e.contains("covered already"), "{e}");
    assert_eq!(files(&d), before);
}

#[test]
fn tl2_a_genuine_event_of_the_same_key_from_another_ledger_is_set_aside() {
    let (d, other) = (four("tl2"), dir("tl2-other"));
    let w = writer(&other, "tl2");
    w.append_event(&fields(7, &key_id("tl2"))).unwrap();
    let l = d.join("evidence-ledger/records.log");
    std::fs::write(&l, files(&d).0 + &files(&other).0).unwrap();
    assert_eq!(writer(&d, "tl2").repair(), Ok(true));
    assert_eq!(verified(&d, "tl2").unwrap(), "OK records=4 checkpoints=4");
}

#[test]
fn tl3_one_genuine_record_left_without_any_checkpoint_is_set_aside() {
    let d = four("tl3");
    let e = d.join("evidence-ledger");
    let one = files(&d).0.lines().nth(2).unwrap().to_string();
    std::fs::write(e.join("records.log"), one + "\n").unwrap();
    std::fs::rename(e.join("checkpoints.log"), e.join("moved-away")).unwrap();
    assert_eq!(writer(&d, "tl3").repair(), Ok(true));
    assert_eq!(verified(&d, "tl3").unwrap(), "OK records=0 checkpoints=0");
}
