//! The node's witness sync sends a ledger whose newest checkpoint is v2 (the gate's appender) in a version 2 request, and a real
//! witness service in-process cosigns it, first alone and then with a consistency proof. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_nodecore::{append_v2, decision_fields};
use entropa_platinum::{init, sync_witnesses};
use entropa_witness::verify_statement;
use entropa_witnessd::{app, FileStateStore, WitnessConfig};
use std::path::{Path, PathBuf};

/// Makes every temporary directory name of this process unique, also for two calls in one clock tick.
static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn tmp(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "b5s-{name}-{}-{nanos}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ))
}

const DEC: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"run-N","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;

fn witness(log_pubkey: &str, state: &std::path::Path) -> (String, String) {
    let key = Probe::from_signing_key_hex(&"c4".repeat(32)).unwrap();
    let wpk = key.pubkey_hex();
    let router = app(
        WitnessConfig {
            logs: vec![(log_pubkey.to_string(), true)],
        },
        FileStateStore::open(state).unwrap(),
        Box::new(key),
    )
    .unwrap();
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
                .unwrap()
        });
    });
    (format!("http://127.0.0.1:{port}"), wpk)
}

fn log_v2(d: &Path, signer: &Probe, from: usize, n: usize) {
    for i in from..from + n {
        let f = decision_fields(
            &DEC.replace("run-N", &format!("run-{i}")),
            &signer.pubkey_hex(),
        )
        .unwrap();
        append_v2(d, "ledger", signer, &f).unwrap();
    }
}

#[test]
fn w9_a_ledger_ending_in_a_v2_checkpoint_is_witnessed_and_then_extended() {
    let d = tmp("w9");
    init(&d).unwrap();
    let signer = Probe::from_signing_key_hex(&"7e".repeat(32)).unwrap();
    let (url, wpk) = witness(&signer.pubkey_hex(), &tmp("w9w"));
    log_v2(&d, &signer, 0, 3);
    let r = sync_witnesses(&d, "ledger", std::slice::from_ref(&url));
    assert!(r[0].is_ok(), "first: {r:?}");
    log_v2(&d, &signer, 3, 2);
    let r = sync_witnesses(&d, "ledger", std::slice::from_ref(&url));
    assert!(r[0].is_ok(), "extension: {r:?}");
    let lines = std::fs::read_to_string(d.join("ledger").join("witness-statements.jsonl")).unwrap();
    let sizes: Vec<u64> = lines
        .lines()
        .map(|l| verify_statement(l, &wpk).unwrap().fields.size)
        .collect();
    assert_eq!(sizes, vec![3, 5]);
}
