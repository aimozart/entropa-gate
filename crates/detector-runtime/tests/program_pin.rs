//! The child PROGRAM is pinned by its sha256, like the model file: checked before every start, and the bytes that were hashed are the
//! bytes that run (the supervisor executes the descriptor it hashed, so swapping the path for another file or link after the check
//! does not change what runs). A FAKE child; no model.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_detector_runtime::{Config, Limits, Supervisor};
use entropa_tiers::detector::{Advice, Detector, DetectorOutcome};
use entropa_tokens::Tier;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};

fn sha256_hex(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(b))
}
fn fake() -> Vec<u8> {
    std::fs::read(env!("CARGO_BIN_EXE_entropa-fake-detector")).unwrap()
}
/// Held while a program file is open for writing AND while a child is started. A child holds, for a moment, every file its parent has
/// open; a program that anybody holds open for writing cannot be started ("text file busy"), so without this a copy made in one test
/// makes a start in another fail.
static FILES: Mutex<()> = Mutex::new(());
fn files() -> MutexGuard<'static, ()> {
    FILES.lock().unwrap_or_else(PoisonError::into_inner)
}
/// A private copy of the fake child that the test may change.
fn copy(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("s10c-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let p = d.join("detector");
    let _files = files();
    std::fs::copy(env!("CARGO_BIN_EXE_entropa-fake-detector"), &p).unwrap();
    p
}
fn cfg(program: PathBuf) -> Config {
    Config {
        program,
        args: vec![],
        work_dir: std::env::temp_dir(),
        limits: Limits::default(),
    }
}
fn score(s: &Supervisor, payload: &str) -> DetectorOutcome {
    // every call may start a child, not only the first
    let _files = files();
    s.score(Tier::T2, payload.as_bytes(), 2000)
}

#[test]
fn q0_the_program_codes_become_closed_advice_codes() {
    let pin = entropa_egress::policy::DetectorPin {
        id: "x".into(),
        kind: entropa_egress::policy::DetectorKind::Encoder,
        sha256: "00".repeat(32),
        budget_ms: 100,
    };
    for (code, want) in [
        ("program_mismatch", "error_program_mismatch"),
        ("program_unreadable", "error_program_unreadable"),
    ] {
        assert_eq!(
            Advice::from_outcome(&pin, &DetectorOutcome::Error(code)).outcome,
            want
        );
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    /// Write the program file in place.
    fn write(p: &std::path::Path, bytes: &[u8]) {
        let _files = files();
        std::fs::write(p, bytes).unwrap();
    }

    #[test]
    fn q1_the_pinned_program_runs() {
        let p = copy("q1");
        let s = Supervisor::pinned(cfg(p), &sha256_hex(&fake())).unwrap();
        let got = score(&s, "answer:11");
        assert!(
            matches!(
                got,
                DetectorOutcome::Scored {
                    score_milli: 11,
                    ..
                }
            ),
            "{got:?}"
        );
    }

    #[test]
    fn q2_a_program_that_does_not_match_its_pin_never_starts() {
        let p = copy("q2");
        let s = Supervisor::pinned(cfg(p), &"ab".repeat(32)).unwrap();
        assert_eq!(
            score(&s, "answer:1"),
            DetectorOutcome::Error("program_mismatch")
        );
        assert_eq!(s.worker_pid(), None);
    }

    #[test]
    fn q3_a_program_changed_after_construction_is_refused_and_the_same_bytes_again_are_accepted() {
        let p = copy("q3");
        let good = fake();
        let s = Supervisor::pinned(cfg(p.clone()), &sha256_hex(&good)).unwrap();
        let mut changed = good.clone();
        changed.push(0);
        write(&p, &changed);
        assert_eq!(
            score(&s, "answer:1"),
            DetectorOutcome::Error("program_mismatch")
        );
        assert_eq!(s.worker_pid(), None);
        write(&p, &good);
        let got = score(&s, "answer:2");
        assert!(
            matches!(got, DetectorOutcome::Scored { score_milli: 2, .. }),
            "{got:?}"
        );
    }

    #[test]
    fn q4_a_missing_program_is_program_unreadable() {
        let s = Supervisor::pinned(
            cfg("/nonexistent/entropa-no-such-detector".into()),
            &sha256_hex(&fake()),
        )
        .unwrap();
        assert_eq!(
            score(&s, "answer:1"),
            DetectorOutcome::Error("program_unreadable")
        );
    }

    #[test]
    fn q5_the_child_is_started_from_the_descriptor_that_was_hashed_not_from_the_path() {
        // a link to the pinned copy: what runs is the hashed open file, named by its descriptor
        let p = copy("q5");
        let link = p.with_file_name("link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&p, &link).unwrap();
        let s = Supervisor::pinned(cfg(link), &sha256_hex(&fake())).unwrap();
        let got = score(&s, "answer:5");
        assert!(matches!(got, DetectorOutcome::Scored { .. }), "{got:?}");
        let pid = s.worker_pid().unwrap();
        let argv0 = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap();
        let argv0 = String::from_utf8_lossy(argv0.split(|b| *b == 0).next().unwrap()).into_owned();
        assert!(argv0.starts_with("/proc/self/fd/"), "{argv0}");
        assert_eq!(
            std::fs::read_link(format!("/proc/{pid}/exe")).unwrap(),
            p.canonicalize().unwrap()
        );
    }

    #[test]
    fn q6_a_program_must_not_be_a_directory_or_unhashable() {
        let d = std::env::temp_dir();
        let s = Supervisor::pinned(cfg(d), &sha256_hex(&fake())).unwrap();
        assert_eq!(
            score(&s, "answer:1"),
            DetectorOutcome::Error("program_unreadable")
        );
    }
}
