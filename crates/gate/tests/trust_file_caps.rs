//! The node's trust files (work trust, revocation list, approvals directory) are read with a size cap: a huge file is refused
//! without being read into memory. One test per process (it measures the process's peak memory). Linux only. Test keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]
use entropa_core::Probe;
use entropa_gate::work::{configure, record_work, set_revocations, WorkError};
use entropa_ledger::Handle;
use entropa_tokens::empty_revocations;

const NOW: u64 = 1_800_000_000;

/// The process's peak resident memory so far, in KiB.
fn peak_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
        .unwrap()
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn tc1_a_huge_revocation_list_is_refused_without_reading_it_into_memory() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("node");
    entropa_gate::keys::init(&dir).unwrap();
    let issuer = Probe::spawn();
    configure(
        &dir,
        &issuer.pubkey_hex(),
        "work-node-1",
        &[("bob", Handle::BuilderAgent)],
    )
    .unwrap();
    set_revocations(&dir, &empty_revocations(&issuer, NOW)).unwrap();
    // the list in force becomes a 1 GiB file (sparse: no disk is used), still owner-only
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(dir.join("work-revocations.bin"))
        .unwrap();
    f.set_len(1 << 30).unwrap();
    drop(f);
    let before = peak_kib();
    let r = record_work(
        &dir,
        b"not a token",
        r#"{"event":"finding","finding_id":"f","severity":"low"}"#,
        NOW,
    );
    let grown_mib = (peak_kib().saturating_sub(before)) / 1024;
    assert!(
        grown_mib < 64,
        "reading the revocation list took {grown_mib} MiB of memory: it was read whole before the size was checked"
    );
    assert_eq!(r.err(), Some(WorkError::Refused("revocation_missing")));
}
