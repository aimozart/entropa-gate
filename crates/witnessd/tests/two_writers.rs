//! Two witness state stores on one directory (as two witness processes would be): a compare-and-swap is one step for
//! both, so when they race from the same version exactly one wins and the other gets a conflict. All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_witness::{State, StateStore, StoreError};
use entropa_witnessd::{FileStateStore, SyncHook, SyncStep};
use std::path::PathBuf;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn tmp(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "tw-{name}-{}-{nanos}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

const LOG: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn state(size: usize, b: u8) -> State {
    State {
        size,
        root: [b; 32],
    }
}

#[test]
fn tw1_two_stores_racing_from_one_version_give_one_winner_and_one_conflict() {
    let dir = tmp("tw1");
    FileStateStore::open(&dir)
        .unwrap()
        .compare_and_swap(LOG, None, &state(2, 0xaa))
        .unwrap();
    let base = FileStateStore::open(&dir)
        .unwrap()
        .get(LOG)
        .unwrap()
        .unwrap()
        .1;

    // store A stops inside its write (after its check, before the file is synced) until it is told to go on
    let (reached_tx, reached_rx) = mpsc::channel::<()>();
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let gate = Mutex::new(Some((reached_tx, go_rx)));
    let hook: SyncHook = Arc::new(move |step| {
        if step == SyncStep::FileSync {
            if let Some((reached, go)) = gate.lock().unwrap().take() {
                reached.send(()).unwrap();
                let _ = go.recv_timeout(Duration::from_secs(30));
            }
        }
        Ok(())
    });
    let a = FileStateStore::open_with_sync_hook(&dir, hook).unwrap();
    let b = FileStateStore::open(&dir).unwrap();

    let base_a = base.clone();
    let ta = std::thread::spawn(move || a.compare_and_swap(LOG, Some(&base_a), &state(3, 0xa3)));
    reached_rx.recv_timeout(Duration::from_secs(30)).unwrap();
    // B starts from the same version while A is inside its write
    let base_b = base.clone();
    let tb = std::thread::spawn(move || b.compare_and_swap(LOG, Some(&base_b), &state(3, 0xb3)));
    // give B the time to finish if nothing holds it back, then let A go on
    std::thread::sleep(Duration::from_millis(500));
    go_tx.send(()).unwrap();
    let ra = ta.join().unwrap();
    let rb = tb.join().unwrap();

    let won = [&ra, &rb].iter().filter(|r| r.is_ok()).count();
    let conflicts = [&ra, &rb]
        .iter()
        .filter(|r| matches!(r, Err(StoreError::Conflict)))
        .count();
    assert_eq!(
        (won, conflicts),
        (1, 1),
        "racing from one version must give one winner and one conflict: A {ra:?}, B {rb:?}"
    );
    let (now, _) = FileStateStore::open(&dir)
        .unwrap()
        .get(LOG)
        .unwrap()
        .unwrap();
    let winner = if ra.is_ok() {
        state(3, 0xa3)
    } else {
        state(3, 0xb3)
    };
    assert_eq!(now, winner, "the stored state is not the winner's");
}

#[test]
fn tw2_a_store_that_cannot_take_the_lock_file_refuses_the_write() {
    let dir = tmp("tw2");
    let store = FileStateStore::open(&dir).unwrap();
    // the lock file cannot be created: a directory stands in its place
    std::fs::create_dir_all(dir.join(".lock")).unwrap();
    let r = store.compare_and_swap(LOG, None, &state(1, 0x01));
    assert!(r.is_err(), "a write went ahead without the lock: {r:?}");
    assert!(
        FileStateStore::open(&dir)
            .unwrap()
            .get(LOG)
            .unwrap()
            .is_none(),
        "the state was written without the lock"
    );
}

// Unix only: makes symbolic links and named pipes
#[cfg(unix)]
#[test]
fn tw3_a_link_or_a_pipe_in_place_of_the_lock_file_is_refused_and_no_file_is_made_elsewhere() {
    for what in ["link", "pipe"] {
        let dir = tmp("tw3");
        let (at, outside) = (dir.join(".lock"), tmp("tw3-other").join("outside"));
        if what == "link" {
            std::os::unix::fs::symlink(&outside, &at).unwrap();
        } else {
            let made = std::process::Command::new("mkfifo").arg(&at).status();
            assert!(made.unwrap().success());
        }
        let r = FileStateStore::open(&dir)
            .unwrap()
            .compare_and_swap(LOG, None, &state(2, 0xaa));
        assert_eq!(
            (r.is_err(), outside.exists()),
            (true, false),
            "{what}: (refused, file made elsewhere)"
        );
    }
}

#[test]
fn tw4_many_first_writes_at_once_to_a_directory_without_the_lock_file_are_all_taken() {
    let mut wrong = Vec::new();
    for _ in 0..50 {
        let dir = tmp("tw4");
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|s| {
            let all: Vec<_> = (0..8)
                .map(|_| {
                    s.spawn(|| {
                        let store = FileStateStore::open(&dir).unwrap();
                        start.wait();
                        store.record_equivocation(LOG, "{}")
                    })
                })
                .collect();
            wrong.extend(all.into_iter().filter_map(|h| h.join().unwrap().err()));
        });
        let kept = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().is_some_and(|x| x == "log"))
            .unwrap();
        assert_eq!(std::fs::read_to_string(kept).unwrap().lines().count(), 8);
    }
    assert!(wrong.is_empty(), "{}: {:?}", wrong.len(), wrong.first());
}

// Unix only: makes a symbolic link
#[cfg(unix)]
#[test]
fn tw5_the_limit_of_the_evidence_log_holds_when_the_log_is_not_text_or_cannot_be_read() {
    let mut wrong = Vec::new();
    let log_of = |dir: &PathBuf| {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().is_some_and(|x| x == "log"))
            .unwrap()
    };
    let write = |dir: &PathBuf| {
        FileStateStore::open(dir)
            .unwrap()
            .record_equivocation(LOG, "{}")
    };
    // not text: the lines still count
    let dir = tmp("tw5");
    write(&dir).unwrap();
    let log = log_of(&dir);
    std::fs::write(&log, b"\xff\n").unwrap();
    for _ in 0..150 {
        let _ = write(&dir);
    }
    let bytes = std::fs::read(&log).unwrap();
    let lines = bytes.iter().filter(|b| **b == b'\n').count();
    if lines != 100 {
        wrong.push(format!("not text: {lines} lines"));
    }
    // it can be written but not read: nothing is added
    let dir = tmp("tw5");
    write(&dir).unwrap();
    let log = log_of(&dir);
    std::fs::set_permissions(&log, std::os::unix::fs::PermissionsExt::from_mode(0o200)).unwrap();
    let r = write(&dir);
    if r.is_ok() || std::fs::metadata(&log).unwrap().len() != 3 {
        wrong.push(format!("not readable: {r:?}"));
    }
    // a link to nothing: no file is made at its other end
    let dir = tmp("tw5");
    write(&dir).unwrap();
    let log = log_of(&dir);
    let outside = tmp("tw5-other").join("outside");
    std::fs::rename(&log, dir.join("before")).unwrap();
    std::os::unix::fs::symlink(&outside, &log).unwrap();
    let r = write(&dir);
    if r.is_ok() || outside.exists() {
        wrong.push(format!(
            "a link to nothing: {r:?}, made {}",
            outside.exists()
        ));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
