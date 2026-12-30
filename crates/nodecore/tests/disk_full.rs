//! Disk-full drills on the append path (Unix only: uses the shell's `ulimit -f`, so the write fails with EFBIG; SIGXFSZ is ignored
//! with `trap`, so the writer sees the error instead of dying). The test binary runs itself again as a child that appends decisions
//! until a write fails, at every file-size limit from 0 to past the end of the ledger. Then space "returns" (no limit): every
//! acknowledged record must be present, the ledger must verify, and the next append must work without manual repair.
//! Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[cfg(unix)]
use entropa_core::Probe;
#[cfg(unix)]
use entropa_ledger::Kind;
#[cfg(unix)]
use entropa_nodecore::{append, decision_fields, verify_ledger, NodeError};
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::{AtomicU32, Ordering};

#[cfg(unix)]
const CHILD_DIR: &str = "ENTROPA_DISKFULL_CHILD_DIR";
#[cfg(unix)]
static SEQ: AtomicU32 = AtomicU32::new(0);

#[cfg(unix)]
fn dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!(
        "nodecore-diskfull-{tag}-{}-{n}",
        std::process::id()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}
#[cfg(unix)]
fn probe() -> Probe {
    Probe::from_signing_key_hex(&format!("{:02x}", 12u8).repeat(32)).unwrap()
}
#[cfg(unix)]
fn req(n: u64) -> String {
    format!(
        r#"{{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic question {n}","output":"SELECT {n}","run_id":"run-full-{n}","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":{n},"output_tokens":4,"cost_micro_usd":9,"ts":{}}}"#,
        1_800_000_000 + n
    )
}
#[cfg(unix)]
fn append_one(d: &Path, n: u64) -> Result<u64, NodeError> {
    let p = probe();
    append(d, "ledger", &p, &decision_fields(&req(n), &p.pubkey_hex())?).map(|r| r.index)
}

/// The child: append until a write fails, printing "ACK <index>" after each acknowledged append. Does nothing in a normal run.
#[cfg(unix)]
#[test]
fn child_appender() {
    let Some(d) = std::env::var_os(CHILD_DIR) else {
        return;
    };
    let d = PathBuf::from(d);
    for n in 0..40 {
        match append_one(&d, n) {
            Ok(i) => println!("ACK {i}"),
            Err(e) => {
                println!("ERR {e:?}");
                return;
            }
        }
    }
}

/// Run the child on `d` under a file-size limit of `blocks` (the shell's unit); returns the acknowledged indexes and whether a
/// write failed.
#[cfg(unix)]
fn run_child(d: &Path, blocks: u64) -> (Vec<u64>, bool) {
    let exe = std::env::current_exe().unwrap();
    let o = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!(
            r#"export LLVM_PROFILE_FILE=/dev/null; trap '' XFSZ; ulimit -f {blocks} && exec "$0" --exact child_appender --nocapture --test-threads=1 -q"#
        ))
        .arg(&exe)
        .env(CHILD_DIR, d)
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    let acked = out
        .lines()
        .filter_map(|l| l.strip_prefix("ACK ").map(|i| i.trim().parse().unwrap()))
        .collect();
    (acked, out.lines().any(|l| l.starts_with("ERR ")))
}

// Unix only: the shell's ulimit -f and trap make the disk "full"
#[cfg(unix)]
#[test]
fn g1_after_a_full_disk_every_acknowledged_record_is_kept_and_the_next_append_works() {
    let mut full_seen = 0;
    for blocks in 0..=64u64 {
        let tag = format!("g1 limit {blocks}");
        let d = dir("g1");
        let (acked, failed) = run_child(&d, blocks);
        if !failed {
            break; // the limit is past everything the child writes: the drill is complete
        }
        full_seen += 1;
        for (n, i) in acked.iter().enumerate() {
            assert_eq!(*i, n as u64, "{tag}: acknowledged indexes are 0, 1, 2, ...");
        }
        // space returns: no limit from here on
        let p = probe();
        let next = append_one(&d, 1_000_000)
            .unwrap_or_else(|e| panic!("{tag}: after space returned the next append fails: {e:?}"));
        assert!(
            next >= acked.len() as u64,
            "{tag}: the next append took index {next}, below the {} acknowledged",
            acked.len()
        );
        let v = verify_ledger(
            &d,
            "ledger",
            |k| k == Kind::PlatinumDecision,
            &p.pubkey_hex(),
        )
        .unwrap_or_else(|e| {
            panic!("{tag}: the ledger does not verify after space returned: {e:?}")
        });
        assert!(
            v.starts_with(&format!("OK records={}", next + 1)),
            "{tag}: {v}"
        );
    }
    assert!(
        full_seen > 5,
        "only {full_seen} limits made a write fail: the drill did not cover the write path"
    );
}
