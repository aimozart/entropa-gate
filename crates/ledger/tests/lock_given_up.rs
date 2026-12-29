//! A writer that is done leaves the store free at once, also while another thread of the program starts other programs: a program
//! being started holds, for a moment, a copy of every open file, and a lock lives as long as one copy does unless it is given up.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Unix only: elsewhere a program being started takes no copies, and /bin/true is not there
#[cfg(unix)]
use entropa_ledger::FileStore;

// Unix only: for the tests below
#[cfg(unix)]
fn new_dir(tag: &str) -> std::path::PathBuf {
    let d = format!("lock-given-up-{tag}-{}", std::process::id());
    let d = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(d);
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// Runs `work` while two threads start programs, and returns what it returns.
// Unix only: starts /bin/true
#[cfg(unix)]
fn while_programs_start<T>(work: impl FnOnce() -> T) -> T {
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};
    let (stop, started) = (AtomicBool::new(false), AtomicU32::new(0));
    std::thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| {
                while !stop.load(Relaxed) {
                    let mut c = std::process::Command::new("/bin/true");
                    assert!(c.current_dir("/").status().unwrap().success());
                    started.fetch_add(1, Relaxed);
                }
            });
        }
        while started.load(Relaxed) < 2 {
            std::thread::yield_now();
        }
        let before = started.load(Relaxed);
        let done = work();
        let during = started.load(Relaxed) - before;
        stop.store(true, Relaxed);
        assert!(
            during >= 10,
            "only {during} programs were started meanwhile"
        );
        done
    })
}

// Unix only: starts /bin/true
#[cfg(unix)]
#[test]
fn lg1_a_store_can_be_opened_again_as_soon_as_it_is_closed() {
    let d = new_dir("lg1");
    let refused = while_programs_start(|| {
        (0..5000)
            .filter(|_| FileStore::open(&d).map(drop).is_err())
            .count()
    });
    assert_eq!(refused, 0, "of 5000 opens, each after a close");
}

// Unix only: starts /bin/true
#[cfg(unix)]
#[test]
fn lg2_a_warm_writer_that_gave_up_its_lock_can_take_it_again_and_so_can_another() {
    let d = new_dir("lg2");
    let mut w = FileStore::open(&d).unwrap().into_warm().unwrap();
    let refused = while_programs_start(|| {
        (0..5000)
            .filter(|i| {
                w.release();
                if i % 2 == 0 {
                    w.resume().is_err()
                } else {
                    FileStore::open(&d).is_err()
                }
            })
            .count()
    });
    assert_eq!(refused, 0, "of 5000, each after the lock was given up");
}
