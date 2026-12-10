//! L4: the ledger writer lock works with the platform's own file locking (written for Windows, where it failed: run 48528756713;
//! it runs on every platform so it is compiled and checked everywhere). One writer appends at once, and while another handle holds
//! the lock a second writer waits for its timeout and is refused with the contention message.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

// Runs off Unix: the Windows job runs it (the lock failure it pins was seen there); it also runs on Linux and macOS
#[test]
fn w9_l4_windows_one_writer_appends_at_once_and_a_held_lock_refuses_a_second() {
    use entropa_core::Probe;
    use entropa_ledger::{
        evidence_fields, ControlCode, Decision, EvidenceRecord, Kind, LabelCode, ReasonCode,
    };
    use entropa_tiers::append::IncrementalLedger;
    use std::time::{Duration, Instant};

    let probe = || {
        Probe::from_signing_key_hex(&hex::encode(blake3::hash(b"windows-lock-l4").as_bytes()))
            .unwrap()
    };
    let key_id = entropa_approvals::key_id(&probe().pubkey_hex());
    let fields = |i: u64| {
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
            key_id: key_id.clone(),
        })
        .unwrap()
    };
    let d = std::env::temp_dir().join(format!("w9-l4-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let w = IncrementalLedger::new(d.clone(), Box::new(probe()));
    let start = Instant::now();
    for i in 0..3 {
        assert_eq!(w.append_event(&fields(i)).unwrap(), i as usize);
    }
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "no lock wait: {:?}",
        start.elapsed()
    );
    // another handle holds the lock: the writer waits for its timeout, then refuses with the contention message
    let held = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(d.join("evidence-ledger/.append.lock"))
        .unwrap();
    held.lock().unwrap();
    let w2 = IncrementalLedger::new(d.clone(), Box::new(probe()))
        .with_lock_timeout(Duration::from_millis(300));
    let e = w2.append_event(&fields(3)).unwrap_err();
    assert_eq!(e, "the ledger is locked by another writer");
    held.unlock().unwrap();
    assert_eq!(w2.append_event(&fields(3)).unwrap(), 3);
}
