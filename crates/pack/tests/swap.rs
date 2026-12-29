//! A pack file that is exchanged between the look at it and the read of it. A thread keeps exchanging one name, always by a rename:
//! now a regular file with WRONG content, now a link to the right content, or a pipe that nobody writes to. Neither may ever be
//! accepted, so one success means that a link was followed after a regular file was seen, and an answer that does not come means
//! that the pipe was opened and waited for. Fake program and model bytes only; a fixed test key.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[cfg(unix)]
use entropa_core::Probe;
#[cfg(unix)]
use entropa_pack::{find_installed, install, verify, PackError, WIRE_VERSION};
#[cfg(unix)]
use serde_json::json;
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::sync::{mpsc, Arc};
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
const SEED: &str = "0707070707070707070707070707070707070707070707070707070707070707";
#[cfg(unix)]
const PROGRAM: &[u8] = b"#fake detector program, never executed by these tests\n";
#[cfg(unix)]
const MODEL: &[u8] = b"fake model bytes 0123456789";
#[cfg(unix)]
const NOTICE: &[u8] = b"enc1: synthetic test component. Apache-2.0.\n";
#[cfg(unix)]
const FILES: [&str; 5] = [
    "manifest.json",
    "manifest.sig",
    "bin/detector",
    "models/enc1.bin",
    "NOTICES/enc1.txt",
];

#[cfg(unix)]
fn key() -> Probe {
    Probe::from_signing_key_hex(SEED).unwrap()
}
#[cfg(unix)]
fn sha(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(b))
}
/// A valid pack in `dir`; the hash of its manifest.
#[cfg(unix)]
fn pack(dir: &Path) -> String {
    let m = json!({
        "format": 1, "name": "e1-demo", "version": "1.0.0", "wire": WIRE_VERSION, "hardware": "cpu",
        "program": { "file": "bin/detector", "sha256": sha(PROGRAM) },
        "components": [{
            "id": "enc1", "file": "models/enc1.bin", "sha256": sha(MODEL),
            "license": "Apache-2.0", "attribution": "NOTICES/enc1.txt", "attribution_sha256": sha(NOTICE)
        }],
        "chain": [{ "component": "enc1", "threshold_milli": 990, "unsure": [600, 990] }],
        "matrix": { "set_sha256": "aa".repeat(32), "result_sha256": "bb".repeat(32) }
    })
    .to_string();
    let sig = key().sign_hex(m.as_bytes());
    for (rel, bytes) in FILES
        .iter()
        .zip([m.as_bytes(), sig.as_bytes(), PROGRAM, MODEL, NOTICE])
    {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }
    sha(m.as_bytes())
}
#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Debug)]
enum Other {
    LinkToTheRightContent,
    Pipe,
}
/// Keep exchanging `dir/rel` while `ask` is called, up to `times`; stops at the first success, and fails when an answer does not come.
#[cfg(unix)]
fn exchanged(
    dir: &Path,
    rel: &str,
    other: Other,
    times: usize,
    ask: impl Fn() -> Result<(), PackError> + Send + 'static,
) -> usize {
    let at = dir.join(rel);
    let side = tempfile::tempdir_in(dir.parent().unwrap()).unwrap();
    let right = side.path().join("right");
    std::fs::rename(&at, &right).unwrap();
    let wrong = side.path().join("wrong");
    let mut bytes = std::fs::read(&right).unwrap();
    bytes[0] ^= 1;
    std::fs::write(&wrong, &bytes).unwrap();
    let second = side.path().join("second");
    match other {
        Other::LinkToTheRightContent => std::os::unix::fs::symlink(&right, &second).unwrap(),
        Other::Pipe => assert!(std::process::Command::new("mkfifo")
            .arg(&second)
            .status()
            .unwrap()
            .success()),
    }
    std::fs::hard_link(&wrong, &at).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let swapper = {
        let (stop, at, next) = (stop.clone(), at.clone(), side.path().join("next"));
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                for from in [&second, &wrong] {
                    std::fs::hard_link(from, &next).unwrap();
                    std::fs::rename(&next, &at).unwrap();
                }
            }
        })
    };
    let (tell, told) = mpsc::channel();
    std::thread::spawn(move || {
        for _ in 0..times {
            if tell.send(ask().is_ok()).is_err() {
                return;
            }
        }
    });
    let (mut answers, mut accepted) = (0, 0);
    while answers < times {
        match told.recv_timeout(Duration::from_secs(20)) {
            Ok(ok) => {
                answers += 1;
                accepted += usize::from(ok);
            }
            Err(_) => {
                stop.store(true, Ordering::Relaxed);
                swapper.join().unwrap();
                panic!(
                    "{rel}, {other:?}: no answer after {answers} questions (a pipe was waited for)"
                );
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    swapper.join().unwrap();
    accepted
}
/// A valid pack and its place, for one round.
#[cfg(unix)]
fn fresh(t: &tempfile::TempDir, name: &str) -> (PathBuf, String) {
    let d = t.path().join(name);
    let pin = pack(&d);
    (d, pin)
}

#[cfg(unix)]
#[test]
fn sw1_verify_never_accepts_a_file_through_a_link_that_appears_after_the_look() {
    let t = tempfile::tempdir().unwrap();
    for (i, rel) in FILES.iter().enumerate() {
        let (d, _) = fresh(&t, &format!("a{i}"));
        let dir = d.clone();
        let n = exchanged(&d, rel, Other::LinkToTheRightContent, 3000, move || {
            verify(&dir, &key().pubkey_hex()).map(|_| ())
        });
        assert_eq!(n, 0, "{rel}: accepted {n} of 3000 times");
    }
}

#[cfg(unix)]
#[test]
fn sw2_verify_never_waits_for_a_pipe_that_appears_after_the_look() {
    let t = tempfile::tempdir().unwrap();
    for (i, rel) in FILES.iter().enumerate() {
        let (d, _) = fresh(&t, &format!("b{i}"));
        let dir = d.clone();
        let n = exchanged(&d, rel, Other::Pipe, 3000, move || {
            verify(&dir, &key().pubkey_hex()).map(|_| ())
        });
        assert_eq!(n, 0, "{rel}");
    }
}

#[cfg(unix)]
#[test]
fn sw3_finding_an_installed_pack_neither_follows_a_link_nor_waits_for_a_pipe() {
    for other in [Other::LinkToTheRightContent, Other::Pipe] {
        let t = tempfile::tempdir().unwrap();
        let (src, pin) = fresh(&t, "src");
        let data = t.path().join("data");
        install(&src, &key().pubkey_hex(), &data).unwrap();
        let d = data.join("packs/e1-demo/1.0.0");
        let n = exchanged(&d, "manifest.json", other, 3000, move || {
            find_installed(&data, &pin, &key().pubkey_hex()).map(|_| ())
        });
        assert_eq!(n, 0, "{other:?}: accepted {n} of 3000 times");
    }
}

#[cfg(unix)]
#[test]
fn sw4_a_pack_whose_files_stay_still_verifies_installs_and_is_found() {
    let t = tempfile::tempdir().unwrap();
    let (src, pin) = fresh(&t, "src");
    let data = t.path().join("data");
    let k = key().pubkey_hex();
    assert!(verify(&src, &k).is_ok());
    assert!(install(&src, &k, &data).is_ok_and(|(_, new)| new));
    assert!(find_installed(&data, &pin, &k).is_ok());
}
