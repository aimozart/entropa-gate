//! Crash drills on the append path (built only with the `faults` test feature, Unix only). The test binary runs itself again as a
//! child that appends decisions in a loop and prints each acknowledged index; the child dies at a named point (an abort placed by
//! the `faults` feature) or by SIGKILL at a seeded random moment. Afterwards the ledger must either verify with every acknowledged
//! record present, or refuse with a named reason; when it verifies, the next append must work and verify too (no manual repair).
//! Synthetic data only.
#![cfg(all(unix, feature = "faults"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_ledger::Kind;
use entropa_nodecore::{append, decision_fields, verify_ledger, NodeError};
use std::io::{BufRead, BufReader};
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

const CHILD_DIR: &str = "ENTROPA_CRASH_CHILD_DIR";
static SEQ: AtomicU32 = AtomicU32::new(0);

fn dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("nodecore-crash-{tag}-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn probe() -> Probe {
    Probe::from_signing_key_hex(&format!("{:02x}", 11u8).repeat(32)).unwrap()
}
fn req(n: u64) -> String {
    format!(
        r#"{{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic question {n}","output":"SELECT {n}","run_id":"run-crash-{n}","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":{n},"output_tokens":4,"cost_micro_usd":9,"ts":{}}}"#,
        1_800_000_000 + n
    )
}
fn append_one(d: &Path, n: u64) -> Result<u64, NodeError> {
    let p = probe();
    append(d, "ledger", &p, &decision_fields(&req(n), &p.pubkey_hex())?).map(|r| r.index)
}

/// The child: append until told to stop or killed, printing "ACK <index>" after each acknowledged append. Does nothing in a normal run.
#[test]
fn child_appender() {
    let Some(d) = std::env::var_os(CHILD_DIR) else {
        return;
    };
    let d = PathBuf::from(d);
    let max: u64 = std::env::var("ENTROPA_CRASH_CHILD_MAX")
        .unwrap()
        .parse()
        .unwrap();
    for n in 0..max {
        match append_one(&d, n) {
            Ok(i) => println!("ACK {i}"),
            Err(e) => {
                println!("ERR {e:?}");
                return;
            }
        }
    }
}

#[cfg(unix)]
/// Run the child on `d`; `kill_after` sends SIGKILL after that long. Returns the acknowledged indexes and how the child ended.
fn run_child(
    d: &Path,
    fault: Option<&str>,
    max: u64,
    kill_after: Option<Duration>,
) -> (Vec<u64>, std::process::ExitStatus) {
    let mut c = Command::new(std::env::current_exe().unwrap());
    c.args([
        "--exact",
        "child_appender",
        "--nocapture",
        "--test-threads=1",
        "-q",
    ])
    .env(CHILD_DIR, d)
    .env("ENTROPA_CRASH_CHILD_MAX", max.to_string())
    .env_remove("ENTROPA_FAULT")
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    if let Some(f) = fault {
        c.env("ENTROPA_FAULT", f);
    }
    let mut child = c.spawn().unwrap();
    let out = child.stdout.take().unwrap();
    let pid = child.id();
    let killer = kill_after.map(|t| {
        std::thread::spawn(move || {
            std::thread::sleep(t);
            let _ = Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .status();
        })
    });
    let acked: Vec<u64> = BufReader::new(out)
        .lines()
        .map_while(Result::ok)
        .filter_map(|l| l.strip_prefix("ACK ").map(|i| i.trim().parse().unwrap()))
        .collect();
    let status = child.wait().unwrap();
    if let Some(k) = killer {
        k.join().unwrap();
    }
    (acked, status)
}

/// The common bar after a crash that left `acked` acknowledged.
fn after_crash(tag: &str, d: &Path, acked: &[u64]) {
    let p = probe();
    let ok_kind = |k: Kind| k == Kind::PlatinumDecision;
    for (n, i) in acked.iter().enumerate() {
        assert_eq!(*i, n as u64, "{tag}: acknowledged indexes are 0, 1, 2, ...");
    }
    match verify_ledger(d, "ledger", ok_kind, &p.pubkey_hex()) {
        Ok(v) => {
            let records: usize = v
                .split_whitespace()
                .find_map(|w| w.strip_prefix("records="))
                .and_then(|n| n.parse().ok())
                .unwrap_or_else(|| panic!("{tag}: no record count in {v}"));
            assert!(
                records >= acked.len(),
                "{tag}: {} acknowledged, {records} verify",
                acked.len()
            );
            let next = append_one(d, 1_000_000).unwrap_or_else(|e| {
                panic!("{tag}: the ledger verifies but the next append fails: {e:?}")
            });
            let v2 = verify_ledger(d, "ledger", ok_kind, &p.pubkey_hex())
                .unwrap_or_else(|e| panic!("{tag}: after the next append (index {next}) the ledger no longer verifies: {e:?}"));
            assert!(
                v2.starts_with(&format!("OK records={}", next + 1)),
                "{tag}: {v2}"
            );
        }
        Err(e) => {
            let m = format!("{e:?}");
            assert!(m.len() > 8, "{tag}: a refusal without a named reason: {m}");
            if m.contains("file ends with a partial line") {
                // a line cut off mid-write (never acknowledged): the next append saves the cut bytes aside first, drops them,
                // says so, and the ledger then verifies with every acknowledged record
                let cut = |f: &str| -> Option<Vec<u8>> {
                    let b = std::fs::read(d.join("ledger").join(f)).unwrap_or_default();
                    if b.is_empty() || b.ends_with(b"\n") {
                        return None;
                    }
                    let keep = b.iter().rposition(|x| *x == b'\n').map_or(0, |i| i + 1);
                    Some(b[keep..].to_vec())
                };
                let cuts: Vec<(&str, Vec<u8>)> = ["records.log", "checkpoints.log"]
                    .into_iter()
                    .filter_map(|f| cut(f).map(|c| (f, c)))
                    .collect();
                assert!(
                    !cuts.is_empty(),
                    "{tag}: refused for a partial line, but no file ends with one"
                );
                let r = append(
                    d,
                    "ledger",
                    &p,
                    &decision_fields(&req(1_000_000), &p.pubkey_hex()).unwrap(),
                )
                .unwrap_or_else(|e| {
                    panic!("{tag}: the next append after a cut line failed: {e:?}")
                });
                assert_eq!(r.repairs.len(), cuts.len(), "{tag}: {:?}", r.repairs);
                for (f, bytes) in &cuts {
                    assert!(
                        r.repairs
                            .iter()
                            .any(|l| l.contains(f) && l.contains(&format!("{f}.partial-1"))),
                        "{tag}: {:?}",
                        r.repairs
                    );
                    assert_eq!(
                        &std::fs::read(d.join("ledger").join(format!("{f}.partial-1"))).unwrap(),
                        bytes,
                        "{tag}: the side file does not hold the cut bytes of {f}"
                    );
                }
                let v2 = verify_ledger(d, "ledger", ok_kind, &p.pubkey_hex()).unwrap_or_else(|e| {
                    panic!("{tag}: after the repairing append the ledger does not verify: {e:?}")
                });
                let records: usize = v2
                    .split_whitespace()
                    .find_map(|w| w.strip_prefix("records="))
                    .and_then(|n| n.parse().ok())
                    .unwrap_or_else(|| panic!("{tag}: no record count in {v2}"));
                assert!(
                    records > acked.len(),
                    "{tag}: {} acknowledged, {records} verify after the next append",
                    acked.len()
                );
            } else if m.contains("the last checkpoint does not cover every record") {
                // a record line was written and its checkpoint never was (never acknowledged): the next append sets it aside,
                // saved first, says so, and the ledger then verifies with every acknowledged record
                let store = entropa_ledger::FileStore::open_read_only(&d.join("ledger")).unwrap();
                let covered = match entropa_ledger::LedgerStore::any_checkpoints(&store).last() {
                    Some(entropa_core::anchor::AnyCheckpoint::V1(c)) => c.size,
                    Some(entropa_core::anchor::AnyCheckpoint::V2(c)) => c.size,
                    Some(entropa_core::anchor::AnyCheckpoint::V3(c)) => c.size,
                    None => 0,
                };
                drop(store);
                assert!(
                    covered >= acked.len(),
                    "{tag}: {} acknowledged, {covered} checkpointed",
                    acked.len()
                );
                let text = std::fs::read_to_string(d.join("ledger").join("records.log")).unwrap();
                let dropped: String = text
                    .lines()
                    .skip(covered)
                    .map(|l| format!("{l}\n"))
                    .collect();
                let k = text.lines().count() - covered;
                let r = append(
                    d,
                    "ledger",
                    &p,
                    &decision_fields(&req(1_000_000), &p.pubkey_hex()).unwrap(),
                )
                .unwrap_or_else(|e| {
                    panic!("{tag}: the next append after an unacknowledged record failed: {e:?}")
                });
                assert_eq!(r.set_aside.len(), 1, "{tag}: {:?}", r.set_aside);
                assert!(
                    r.set_aside[0].contains(&format!("{k} record")),
                    "{tag}: {:?}",
                    r.set_aside
                );
                assert_eq!(
                    std::fs::read_to_string(d.join("ledger").join("records.log.uncovered-1"))
                        .unwrap(),
                    dropped,
                    "{tag}: the set-aside file does not hold the dropped record lines"
                );
                let v2 = verify_ledger(d, "ledger", ok_kind, &p.pubkey_hex()).unwrap_or_else(|e| {
                    panic!("{tag}: after the set-aside append the ledger does not verify: {e:?}")
                });
                assert!(
                    v2.starts_with(&format!("OK records={}", covered + 1)),
                    "{tag}: {v2}"
                );
            } else {
                assert!(
                    append_one(d, 1_000_000).is_err(),
                    "{tag}: the ledger refuses to verify ({m}) but still takes appends"
                );
            }
        }
    }
}

fn at_point(tag: &str, point: &str) {
    for k in [1u32, 2, 5] {
        let d = dir(tag);
        let (acked, st) = run_child(&d, Some(&format!("{point}@{k}")), 50, None);
        assert_eq!(
            st.signal(),
            Some(6),
            "{tag}: the child did not abort at {point}@{k} ({st:?})"
        );
        assert_eq!(
            acked.len() as u32,
            k - 1,
            "{tag}: {point}@{k} hit after {} acknowledged appends",
            acked.len()
        );
        after_crash(&format!("{tag}@{k}"), &d, &acked);
    }
}

#[test]
fn f1_killed_after_the_record_line_and_before_its_checkpoint() {
    at_point("f1", "after-record");
}

#[test]
fn f2_killed_halfway_through_writing_a_record_line() {
    at_point("f2", "torn-record");
}

#[test]
fn f3_killed_halfway_through_writing_a_checkpoint_line() {
    at_point("f3", "torn-checkpoint");
}

#[test]
fn f4_killed_after_the_checkpoint_line_and_before_the_append_returns() {
    at_point("f4", "after-checkpoint");
}

#[test]
fn f5_killed_at_seeded_random_moments() {
    let runs: u64 = std::env::var("CRASH_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000);
    let mut x: u64 = 0x5eed_0fd1;
    for r in 0..runs {
        x = x
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let wait = Duration::from_micros(2_000 + (x >> 33) % 60_000);
        let d = dir("f5");
        let (acked, _) = run_child(&d, None, 200, Some(wait));
        after_crash(&format!("f5 run {r} after {wait:?}"), &d, &acked);
    }
}
