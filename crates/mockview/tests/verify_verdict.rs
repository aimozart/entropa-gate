//! The reader's verify command takes the public key it checks against, so its verdict is always pinned: after the OK line
//! it names that key, `Verified against log key FINGERPRINT` (the first 16 hex digits of BLAKE3 over the key bytes).
//! Synthetic data and a fixed throwaway key only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use std::path::PathBuf;

fn scratch(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("vv-{tag}-{}-{nanos}", std::process::id()))
}

#[test]
fn vv1_the_verdict_names_the_key_it_was_checked_against() {
    let d = scratch("vv1");
    std::fs::create_dir_all(d.join("evidence-ledger")).unwrap();
    let p = Probe::from_signing_key_hex(&"0b".repeat(32)).unwrap();
    let pk = p.pubkey_hex();
    for i in 0..3u64 {
        let req = format!(
            r#"{{"kind":"evidence.policy","label":"policy_verdict","decision":"allow","reason":"within_limits","control":"hitrust_01_access_control","total":1,"passed":1,"flagged":0,"detail":"d{i}","run_id":"{i:064x}","ts":{}}}"#,
            1_800_000_000 + i
        );
        let f = entropa_nodecore::evidence_event(&req, &pk).unwrap();
        entropa_nodecore::append(&d, "evidence-ledger", &p, &f).unwrap();
    }
    let fp = hex::encode(&blake3::hash(&hex::decode(&pk).unwrap()).as_bytes()[..8]);
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-mockview"))
        .arg("verify")
        .arg(&d)
        .arg(&pk)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(
        String::from_utf8_lossy(&o.stdout),
        format!("OK records=3 checkpoints=3\nVerified against log key {fp}\n")
    );
}
