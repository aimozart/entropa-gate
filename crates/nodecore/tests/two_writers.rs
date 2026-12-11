//! Two writer processes on one ledger directory (Unix only: the child is killed with SIGKILL). The test binary runs itself again as
//! two children that append in a loop; a child that finds the store locked by the other tries again. Bar: no torn or interleaved
//! line, the ledger holds exactly the acknowledged records of both and verifies. When one writer is killed mid-run, its lock file
//! stays: the other must refuse with the lock reason (never write past it) until a person removes it (the documented step), and
//! then every acknowledged record of both is present and the ledger verifies. Synthetic data only. TWO_WRITER_APPENDS sets the
//! appends per writer (default 200: every append re-reads the whole ledger, so the cost grows with its size).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[cfg(unix)]
use entropa_core::Probe;
#[cfg(unix)]
use entropa_ledger::Kind;
#[cfg(unix)]
use entropa_nodecore::{append, decision_fields, verify_ledger, NodeError};
#[cfg(unix)]
use std::io::{BufRead, BufReader};
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::{Child, Command, Stdio};
#[cfg(unix)]
use std::sync::atomic::{AtomicU32, Ordering};
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
const CHILD_DIR: &str = "ENTROPA_TWO_WRITERS_DIR";
#[cfg(unix)]
static SEQ: AtomicU32 = AtomicU32::new(0);

#[cfg(unix)]
fn dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("nodecore-two-{tag}-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}
#[cfg(unix)]
fn probe() -> Probe {
    Probe::from_signing_key_hex(&format!("{:02x}", 13u8).repeat(32)).unwrap()
}
#[cfg(unix)]
fn req(w: u64, n: u64) -> String {
    format!(
        r#"{{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"writer {w} question {n}","output":"SELECT {n}","run_id":"run-w{w}-{n}","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":{n},"output_tokens":4,"cost_micro_usd":9,"ts":{}}}"#,
        1_800_000_000 + n
    )
}
#[cfg(unix)]
fn append_one(d: &Path, w: u64, n: u64) -> Result<u64, NodeError> {
    let p = probe();
    append(
        d,
        "ledger",
        &p,
        &decision_fields(&req(w, n), &p.pubkey_hex())?,
    )
    .map(|r| r.index)
}
#[cfg(unix)]
fn locked(e: &NodeError) -> bool {
    format!("{e:?}").contains("lock file")
}
#[cfg(unix)]
fn appends() -> u64 {
    std::env::var("TWO_WRITER_APPENDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200)
}

/// The child: writer W appends N decisions, retrying while the store is locked, printing "ACK <index>" after each; gives up with
/// "STUCK" after 10 s of nothing but lock refusals. Does nothing in a normal run.
#[cfg(unix)]
#[test]
fn child_writer() {
    let Some(d) = std::env::var_os(CHILD_DIR) else {
        return;
    };
    let d = PathBuf::from(d);
    let w: u64 = std::env::var("ENTROPA_TWO_WRITERS_W")
        .unwrap()
        .parse()
        .unwrap();
    let n: u64 = std::env::var("ENTROPA_TWO_WRITERS_N")
        .unwrap()
        .parse()
        .unwrap();
    let mut since = Instant::now();
    let mut k = 0;
    while k < n {
        match append_one(&d, w, k) {
            Ok(i) => {
                println!("ACK {i}");
                k += 1;
                since = Instant::now();
            }
            Err(e) if locked(&e) => {
                if since.elapsed() > Duration::from_secs(10) {
                    println!("STUCK {e:?}");
                    return;
                }
                std::thread::yield_now();
            }
            Err(e) => {
                println!("ERR {e:?}");
                return;
            }
        }
    }
}

#[cfg(unix)]
fn spawn(d: &Path, w: u64, n: u64) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "child_writer",
            "--nocapture",
            "--test-threads=1",
            "-q",
        ])
        .env(CHILD_DIR, d)
        .env("ENTROPA_TWO_WRITERS_W", w.to_string())
        .env("ENTROPA_TWO_WRITERS_N", n.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}
/// Read a child's output to its end: (acknowledged indexes, other lines).
#[cfg(unix)]
fn collect(c: &mut Child) -> (Vec<u64>, Vec<String>) {
    let mut acked = Vec::new();
    let mut other = Vec::new();
    for l in BufReader::new(c.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok)
    {
        match l.strip_prefix("ACK ") {
            Some(i) => acked.push(i.trim().parse().unwrap()),
            // only the child's own lines (the test harness prints its own progress too)
            None if l.starts_with("STUCK") || l.starts_with("ERR") => other.push(l),
            None => {}
        }
    }
    (acked, other)
}
#[cfg(unix)]
fn verify(d: &Path) -> Result<String, NodeError> {
    verify_ledger(
        d,
        "ledger",
        |k| k == Kind::PlatinumDecision,
        &probe().pubkey_hex(),
    )
}
/// Every line of both ledger files ends with its newline and parses as what it should be (no torn or interleaved line).
#[cfg(unix)]
fn lines_whole(d: &Path) {
    for f in ["records.log", "checkpoints.log"] {
        let b = std::fs::read(d.join("ledger").join(f)).unwrap();
        assert!(b.is_empty() || b.ends_with(b"\n"), "{f} ends inside a line");
        for (n, l) in b
            .split(|c| *c == b'\n')
            .filter(|l| !l.is_empty())
            .enumerate()
        {
            let t = std::str::from_utf8(l).unwrap_or_else(|_| panic!("{f} line {n} is not text"));
            if f == "records.log" {
                assert!(hex::decode(t).is_ok(), "{f} line {n} is not one hex record");
            } else {
                assert!(
                    serde_json::from_str::<serde_json::Value>(t).is_ok(),
                    "{f} line {n} is not one JSON checkpoint"
                );
            }
        }
    }
}

// Unix only: two child processes on one directory, and (h2) one of them is killed with SIGKILL
#[cfg(unix)]
#[test]
fn h1_two_writers_on_one_ledger_keep_every_acknowledged_record_and_nothing_else() {
    let d = dir("h1");
    let n = appends();
    let (mut a, mut b) = (spawn(&d, 1, n), spawn(&d, 2, n));
    let ((aa, ao), (ba, bo)) = (collect(&mut a), collect(&mut b));
    a.wait().unwrap();
    b.wait().unwrap();
    assert!(
        ao.is_empty() && bo.is_empty(),
        "a writer stopped: {ao:?} {bo:?}"
    );
    assert_eq!(
        (aa.len() as u64, ba.len() as u64),
        (n, n),
        "both writers finished"
    );
    let mut all: Vec<u64> = aa.iter().chain(&ba).copied().collect();
    all.sort_unstable();
    assert_eq!(
        all,
        (0..2 * n).collect::<Vec<_>>(),
        "every index acknowledged exactly once"
    );
    lines_whole(&d);
    let v = verify(&d).unwrap_or_else(|e| panic!("the ledger does not verify: {e:?}"));
    assert!(v.starts_with(&format!("OK records={}", 2 * n)), "{v}");
}

// Unix only: two child processes on one directory, and one of them is killed with SIGKILL
#[cfg(unix)]
#[test]
fn h2_when_one_writer_is_killed_the_other_refuses_until_its_lock_is_removed_and_nothing_is_lost() {
    let d = dir("h2");
    let n = appends();
    let (mut a, mut b) = (spawn(&d, 1, n), spawn(&d, 2, n));
    // let both run a while, then kill writer 1 with SIGKILL
    std::thread::sleep(Duration::from_millis(300));
    Command::new("kill")
        .args(["-KILL", &a.id().to_string()])
        .status()
        .unwrap();
    let ((aa, _), (ba, bo)) = (collect(&mut a), collect(&mut b));
    a.wait().unwrap();
    b.wait().unwrap();
    let lock = d.join("ledger").join(".lock");
    if (ba.len() as u64) < n {
        // writer 2 stopped: only ever because of writer 1's stale lock, and never by writing past it
        assert!(
            bo.iter()
                .any(|l| l.starts_with("STUCK") && l.contains("lock file")),
            "writer 2 stopped otherwise: {bo:?}"
        );
        assert!(
            lock.exists(),
            "writer 2 stopped on a lock that is not there"
        );
        // the documented step: a person removes the stale lock (moved aside, kept for the record)
        std::fs::rename(&lock, d.join("stale-lock-removed-by-hand")).unwrap();
    }
    lines_whole(&d);
    let v = verify(&d)
        .unwrap_or_else(|e| panic!("the ledger does not verify after the documented step: {e:?}"));
    let records: u64 = v
        .split_whitespace()
        .find_map(|w| w.strip_prefix("records="))
        .unwrap()
        .parse()
        .unwrap();
    let acked = (aa.len() + ba.len()) as u64;
    // at most one record more than acknowledged: writer 1 may have died between writing a record and acknowledging it
    assert!(
        records == acked || records == acked + 1,
        "{records} records, {acked} acknowledged"
    );
    let next = append_one(&d, 3, 0)
        .unwrap_or_else(|e| panic!("after the documented step the next append fails: {e:?}"));
    assert_eq!(next, records);
}
