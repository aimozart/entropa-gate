//! The witness and checkpoint timestamps: a timestamp too far ahead of the witness clock is refused, one lower than the
//! last stored for the log is refused (equal is allowed), the last timestamp is stored with the state in the same step,
//! and a state file written before timestamps were kept still loads. Real files for state. All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::merkle::{consistency_proof, leaf_hash, Hash};
use entropa_core::transparency_log::TransparencyLog;
use entropa_core::Probe;
use entropa_witness::{log_id_for, LogConfig, StateStore, Witness, WitnessError};
use entropa_witnessd::{max_future_secs, FileStateStore};
use serde_json::json;
use std::path::{Path, PathBuf};

static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn tmp(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "wt-{name}-{}-{nanos}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

const NOW: u64 = 1_800_000_000;

struct Log {
    probe: Probe,
    leaves: Vec<Hash>,
}

impl Log {
    fn new() -> Log {
        Log {
            probe: Probe::from_signing_key_hex(&"5c".repeat(32)).unwrap(),
            leaves: (0..16)
                .map(|i| leaf_hash(format!("wt-{i}").as_bytes()))
                .collect(),
        }
    }
    fn id(&self) -> String {
        log_id_for(&self.probe.pubkey_hex())
    }
    fn root(&self, n: usize) -> String {
        let mut l = TransparencyLog::new();
        for i in 0..n {
            l.append(format!("wt-{i}").as_bytes());
        }
        hex::encode(l.checkpoint(&self.probe, 1).root)
    }
    /// A cosign request for the first `n` records, dated `ts`, with a proof from `old` records.
    fn request(&self, n: usize, old: usize, ts: u64) -> String {
        let mut l = TransparencyLog::new();
        for i in 0..n {
            l.append(format!("wt-{i}").as_bytes());
        }
        let cp = l.checkpoint(&self.probe, ts);
        let proof: Vec<String> = if old == 0 || old == n {
            vec![]
        } else {
            consistency_proof(&self.leaves[..n], old)
                .unwrap()
                .iter()
                .map(hex::encode)
                .collect()
        };
        json!({"v":1,"log_id":self.id(),"checkpoint":{"root":hex::encode(cp.root),"size":cp.size,"timestamp":cp.timestamp,"proposer_pubkey":cp.proposer_pubkey,"signature":cp.signature},"consistency":proof}).to_string()
    }
}

fn witness(dir: &Path, log: &Log) -> Witness<FileStateStore, Probe> {
    let cfg = LogConfig {
        log_id: log.id(),
        pubkey_hex: log.probe.pubkey_hex(),
        allow_first: true,
    };
    Witness::new(
        vec![cfg],
        FileStateStore::open(dir).unwrap(),
        Probe::from_signing_key_hex(&"9a".repeat(32)).unwrap(),
    )
    .unwrap()
}

fn stored_size(dir: &Path, log: &Log) -> Option<usize> {
    FileStateStore::open(dir)
        .unwrap()
        .get(&log.id())
        .unwrap()
        .map(|(s, _)| s.size)
}

#[test]
fn wt1_a_timestamp_more_than_the_limit_ahead_of_the_witness_clock_is_refused() {
    let (dir, log) = (tmp("wt1"), Log::new());
    let w = witness(&dir, &log);
    assert_eq!(
        w.cosign(&log.request(2, 0, NOW + 601), NOW),
        Err(WitnessError::TimestampInFuture)
    );
    assert_eq!(
        stored_size(&dir, &log),
        None,
        "a refused checkpoint changed the state"
    );
    assert!(
        w.cosign(&log.request(2, 0, NOW + 600), NOW).is_ok(),
        "the limit itself is allowed"
    );
}

#[test]
fn wt2_a_timestamp_before_the_stored_one_is_refused_and_an_equal_one_is_allowed() {
    let (dir, log) = (tmp("wt2"), Log::new());
    let w = witness(&dir, &log);
    w.cosign(&log.request(2, 0, NOW - 100), NOW).unwrap();
    assert_eq!(
        w.cosign(&log.request(3, 2, NOW - 101), NOW),
        Err(WitnessError::TimestampBackwards)
    );
    assert_eq!(
        stored_size(&dir, &log),
        Some(2),
        "a refused checkpoint changed the state"
    );
    assert!(
        w.cosign(&log.request(3, 2, NOW - 100), NOW).is_ok(),
        "an equal timestamp is allowed"
    );
}

#[test]
fn wt3_the_same_tree_cannot_go_back_to_an_older_timestamp() {
    let (dir, log) = (tmp("wt3"), Log::new());
    let w = witness(&dir, &log);
    w.cosign(&log.request(2, 0, NOW - 100), NOW).unwrap();
    w.cosign(&log.request(2, 2, NOW - 95), NOW).unwrap();
    assert_eq!(
        w.cosign(&log.request(2, 2, NOW - 99), NOW),
        Err(WitnessError::TimestampBackwards)
    );
}

#[test]
fn wt4_a_state_file_without_a_timestamp_still_loads_and_then_keeps_one() {
    let (dir, log) = (tmp("wt4"), Log::new());
    // the state as an older witness wrote it: size and root only
    std::fs::write(
        dir.join(format!("{}.state", log.id())),
        format!("2 {}\n", log.root(2)),
    )
    .unwrap();
    let w = witness(&dir, &log);
    w.cosign(&log.request(3, 2, NOW - 50), NOW)
        .expect("an old state file without a timestamp must still load");
    let text = std::fs::read_to_string(dir.join(format!("{}.state", log.id()))).unwrap();
    assert!(
        text.split_whitespace().any(|t| t == (NOW - 50).to_string()),
        "the timestamp was not stored with the state: {text:?}"
    );
    assert_eq!(
        w.cosign(&log.request(4, 3, NOW - 51), NOW),
        Err(WitnessError::TimestampBackwards)
    );
}

#[test]
fn wt5_the_last_timestamp_survives_a_restart() {
    let (dir, log) = (tmp("wt5"), Log::new());
    witness(&dir, &log)
        .cosign(&log.request(2, 0, NOW - 100), NOW)
        .unwrap();
    let again = witness(&dir, &log);
    assert_eq!(
        again.cosign(&log.request(3, 2, NOW - 101), NOW),
        Err(WitnessError::TimestampBackwards)
    );
}

#[test]
fn wt6_the_future_limit_is_settable() {
    let (dir, log) = (tmp("wt6"), Log::new());
    let w = witness(&dir, &log).with_max_future_secs(30);
    assert_eq!(
        w.cosign(&log.request(2, 0, NOW + 31), NOW),
        Err(WitnessError::TimestampInFuture)
    );
    assert!(w.cosign(&log.request(2, 0, NOW + 30), NOW).is_ok());
}

#[test]
fn wt7_the_service_setting_is_a_whole_number_or_the_service_does_not_start() {
    assert_eq!(max_future_secs(None), Ok(600));
    assert_eq!(max_future_secs(Some("")), Ok(600));
    assert_eq!(max_future_secs(Some("30")), Ok(30));
    assert_eq!(max_future_secs(Some("0")), Ok(0));
    for bad in ["x", "-1", "1.5", " 30", "30s", "99999999999999999999999"] {
        assert!(max_future_secs(Some(bad)).is_err(), "{bad:?} was accepted");
    }
}
