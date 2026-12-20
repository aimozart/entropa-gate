//! A new witness state is on disk before its statement is returned: the temporary file is synced, renamed over the
//! state file, and the directory is synced; a step that fails refuses the cosign and returns no statement. The steps
//! are observed through the store's sync hook; a real power loss is not exercised here. All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::merkle::{consistency_proof, leaf_hash, Hash};
use entropa_core::transparency_log::TransparencyLog;
use entropa_core::Probe;
use entropa_witness::{log_id_for, verify_statement};
use entropa_witnessd::{app, FileStateStore, SyncHook, SyncStep, WitnessConfig};
use serde_json::json;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Makes every temporary directory name of this process unique, also for two calls in one clock tick.
static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn tmp(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "wdd-{name}-{}-{nanos}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ))
}

struct Log {
    probe: Probe,
    prefix: &'static str,
    leaves: Vec<Hash>,
}
impl Log {
    fn new(seed: &str, prefix: &'static str, n: usize) -> Log {
        let probe = Probe::from_signing_key_hex(&seed.repeat(32)).unwrap();
        let leaves = (0..n)
            .map(|i| leaf_hash(format!("{prefix}-{i}").as_bytes()))
            .collect();
        Log {
            probe,
            prefix,
            leaves,
        }
    }
    fn id(&self) -> String {
        log_id_for(&self.probe.pubkey_hex())
    }
    fn request(&self, n: usize, old: usize) -> String {
        let mut l = TransparencyLog::new();
        for i in 0..n {
            l.append(format!("{}-{i}", self.prefix).as_bytes());
        }
        let cp = l.checkpoint(&self.probe, 1_699_999_000 + n as u64);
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

/// Start a witness whose store calls `hook` before each write step; returns the port and the witness key.
fn start(dir: &Path, log: &Log, hook: SyncHook) -> (u16, String) {
    let witness_key = Probe::from_signing_key_hex(&"9a".repeat(32)).unwrap();
    let pubkey = witness_key.pubkey_hex();
    let cfg = WitnessConfig {
        logs: vec![(log.probe.pubkey_hex(), true)],
    };
    let store = FileStateStore::open_with_sync_hook(dir, hook).unwrap();
    let router = app(cfg, store, Box::new(witness_key)).unwrap();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            axum::serve(tokio::net::TcpListener::from_std(l).unwrap(), router)
                .await
                .unwrap();
        });
    });
    (port, pubkey)
}

fn http(port: u16, body: &str) -> (u16, String) {
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let req = format!("POST /v1/cosign HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\nContent-Type: application/json\r\n\r\n{body}", body.len());
    c.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = c.read_to_string(&mut out);
    let code = out
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (code, out.split("\r\n\r\n").nth(1).unwrap_or("").to_string())
}

/// A hook that records every step and fails the step `fail_at`, if any.
fn recorder(fail_at: Option<SyncStep>) -> (SyncHook, Arc<Mutex<Vec<SyncStep>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    let hook: SyncHook = Arc::new(move |step| {
        s2.lock().unwrap().push(step);
        if Some(step) == fail_at {
            Err(std::io::Error::other("injected sync failure"))
        } else {
            Ok(())
        }
    });
    (hook, seen)
}

#[test]
fn d1_each_new_state_syncs_the_file_then_renames_then_syncs_the_directory_before_the_answer() {
    let log = Log::new("2e", "dur", 6);
    let (hook, seen) = recorder(None);
    let (port, wpk) = start(&tmp("d1"), &log, hook);
    let (c, b) = http(port, &log.request(3, 0));
    assert_eq!(c, 200, "{b}");
    verify_statement(&b, &wpk).unwrap();
    let one = [SyncStep::FileSync, SyncStep::Rename, SyncStep::DirSync];
    assert_eq!(*seen.lock().unwrap(), one, "first state");
    let (c, b) = http(port, &log.request(6, 3));
    assert_eq!(c, 200, "{b}");
    let two: Vec<SyncStep> = one.iter().chain(one.iter()).copied().collect();
    assert_eq!(
        *seen.lock().unwrap(),
        two,
        "an extension writes the same way"
    );
    // an unchanged state is not written again
    assert_eq!(http(port, &log.request(6, 6)).0, 200);
    assert_eq!(*seen.lock().unwrap(), two, "a repeat writes nothing");
}

/// A refused cosign answers the fixed internal error and nothing else: no statement, no signature.
fn assert_refused(code: u16, body: &str) {
    assert_eq!(code, 500, "{body}");
    assert_eq!(body, "{\"error\":\"internal\"}");
}

#[test]
fn d2_a_failing_file_sync_refuses_the_cosign_and_leaves_no_state() {
    let log = Log::new("3d", "dur", 3);
    let dir = tmp("d2");
    let (hook, seen) = recorder(Some(SyncStep::FileSync));
    let (port, _) = start(&dir, &log, hook);
    let (c, b) = http(port, &log.request(3, 0));
    assert_refused(c, &b);
    assert_eq!(
        *seen.lock().unwrap(),
        [SyncStep::FileSync],
        "stops at the failing step"
    );
    assert!(
        !dir.join(format!("{}.state", log.id())).exists(),
        "the state was not replaced"
    );
}

#[test]
fn d3_a_failing_directory_sync_refuses_the_cosign() {
    let log = Log::new("4c", "dur", 3);
    let (hook, seen) = recorder(Some(SyncStep::DirSync));
    let (port, _) = start(&tmp("d3"), &log, hook);
    let (c, b) = http(port, &log.request(3, 0));
    assert_refused(c, &b);
    assert_eq!(
        *seen.lock().unwrap(),
        [SyncStep::FileSync, SyncStep::Rename, SyncStep::DirSync]
    );
}

#[test]
fn d4_a_failing_rename_refuses_the_cosign_and_leaves_no_state() {
    let log = Log::new("5b", "dur", 3);
    let dir = tmp("d4");
    let (hook, _) = recorder(Some(SyncStep::Rename));
    let (port, _) = start(&dir, &log, hook);
    let (c, b) = http(port, &log.request(3, 0));
    assert_refused(c, &b);
    assert!(
        !dir.join(format!("{}.state", log.id())).exists(),
        "the state was not replaced"
    );
}
