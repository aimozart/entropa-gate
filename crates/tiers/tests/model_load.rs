//! Loading a detector model file: a file larger than the cap is refused (never read whole), a FIFO at the path is refused at once
//! (never waited on), and a file at the cap still loads.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use entropa_egress::policy::{DetectorKind, DetectorPin};
use entropa_tiers::detector::{LoadError, ModelFile, MAX_MODEL_BYTES};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn scratch(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("ml-{tag}-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn pin_for(bytes: &[u8]) -> DetectorPin {
    use sha2::{Digest, Sha256};
    DetectorPin {
        id: "ml-test".into(),
        kind: DetectorKind::Encoder,
        sha256: hex::encode(Sha256::digest(bytes)),
        budget_ms: 100,
    }
}
fn file(tag: &str, len: usize) -> (PathBuf, DetectorPin) {
    let bytes: Vec<u8> = (0..len).map(|i| (i * 7 % 251) as u8).collect();
    let p = scratch(tag).join("model.bin");
    std::fs::write(&p, &bytes).unwrap();
    (p, pin_for(&bytes))
}

#[test]
fn ml1_a_model_file_larger_than_the_cap_is_refused_and_one_at_the_cap_loads() {
    assert_eq!(MAX_MODEL_BYTES, 4 * 1024 * 1024 * 1024);
    // one byte over the cap, with a pin that matches its bytes: refused for its size, not loaded
    let (p, pin) = file("over", 1025);
    assert_eq!(
        ModelFile::load_capped(&p, &pin, 1024).err(),
        Some(LoadError::TooLarge)
    );
    // at the cap: loads
    let (p, pin) = file("at", 1024);
    let m = ModelFile::load_capped(&p, &pin, 1024).unwrap();
    assert_eq!(m.bytes().len(), 1024);
    // the default cap loads a small file
    assert!(ModelFile::load(&p, &pin).is_ok());
}

#[cfg(unix)]
#[test]
fn ml2_a_fifo_at_the_model_path_is_refused_at_once() {
    let p = scratch("fifo").join("model.bin");
    let ok = std::process::Command::new("mkfifo")
        .arg(&p)
        .status()
        .expect("mkfifo runs")
        .success();
    assert!(ok, "mkfifo failed");
    let pin = pin_for(b"anything");
    let (tx, rx) = std::sync::mpsc::channel();
    let q = p.clone();
    std::thread::spawn(move || {
        let _ = tx.send(ModelFile::load(&q, &pin).err());
    });
    let got = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("loading a FIFO must not wait for a writer");
    assert_eq!(got, Some(LoadError::Unreadable));
}
