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

/// The evidence log of `LOG` in `dir`.
fn evidence_log(dir: &std::path::Path) -> PathBuf {
    dir.join(format!("{LOG}.equivocation.log"))
}

// Unix only: makes a symbolic link
#[cfg(unix)]
#[test]
fn tw6_an_evidence_log_that_is_a_link_to_a_file_is_refused_and_that_file_is_not_written() {
    let dir = tmp("tw6");
    let outside = tmp("tw6-other").join("outside");
    std::fs::write(&outside, "before\n").unwrap();
    std::os::unix::fs::symlink(&outside, evidence_log(&dir)).unwrap();
    let r = FileStateStore::open(&dir)
        .unwrap()
        .record_equivocation(LOG, "{}");
    let after = std::fs::read_to_string(&outside).unwrap();
    assert_eq!((r.is_err(), after.as_str()), (true, "before\n"));
}

#[test]
fn tw7_evidence_too_large_to_keep_leaves_its_hash_and_size_and_the_log_stays_within_its_limit() {
    const WHOLE: u64 = 4 * 1024 * 1024;
    let mut wrong = Vec::new();
    let piece = |i: usize, len: usize| format!(r#"{{"n":"{i:03}","x":"{}"}}"#, "a".repeat(len));
    // (what, pieces, letters in each, how many are kept whole: at least, at most)
    let cases = [
        ("of the usual size", 100, 12 * 1024, 100, 100),
        ("each too large", 12, 4_000_000, 0, 0),
        ("together too large", 100, 60 * 1024, 50, 69),
    ];
    for (what, count, len, least, most) in cases {
        let dir = tmp("tw7");
        let store = FileStateStore::open(&dir).unwrap();
        let pieces: Vec<String> = (0..count).map(|i| piece(i, len)).collect();
        for p in &pieces {
            store.record_equivocation(LOG, p).unwrap();
        }
        let size = std::fs::metadata(evidence_log(&dir)).unwrap().len();
        if size > WHOLE {
            wrong.push(format!("{what}: {size} bytes"));
        }
        let text = std::fs::read_to_string(evidence_log(&dir)).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        if lines.len() != count {
            wrong.push(format!("{what}: {} lines for {count}", lines.len()));
        }
        let mut whole = 0;
        for (p, line) in pieces.iter().zip(&lines) {
            if p == line {
                whole += 1;
                continue;
            }
            let v: serde_json::Value = serde_json::from_str(line).unwrap_or_default();
            let hash = blake3::hash(p.as_bytes()).to_hex().to_string();
            let said = v["type"] == "witness.evidence.left_out"
                && v["log_id"] == LOG
                && v["blake3"] == hash.as_str()
                && v["bytes"] == p.len();
            if !said {
                wrong.push(format!("{what}: {:.80}", line));
            }
        }
        if whole < least || whole > most {
            wrong.push(format!("{what}: {whole} kept whole"));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong: {:#?}",
        wrong.len(),
        wrong.iter().take(6).collect::<Vec<_>>()
    );
}

#[test]
fn tw8_pieces_that_fill_the_evidence_log_to_its_limit_leave_room_for_the_lines_after_them() {
    const WHOLE: usize = 4 * 1024 * 1024;
    let dir = tmp("tw8");
    let store = FileStateStore::open(&dir).unwrap();
    // 70 of these lines would fill the log up to its last bytes
    let piece = "a".repeat(WHOLE / 70 - 1);
    for _ in 0..100 {
        store.record_equivocation(LOG, &piece).unwrap();
    }
    let text = std::fs::read_to_string(evidence_log(&dir)).unwrap();
    assert_eq!(
        (text.lines().count(), text.len() <= WHOLE),
        (100, true),
        "{} bytes",
        text.len()
    );
}

#[test]
fn tw9_a_piece_after_a_cut_last_line_of_the_evidence_log_gets_a_line_of_its_own() {
    let dir = tmp("tw9");
    std::fs::write(evidence_log(&dir), "{\"n\":1}\n{\"n\":2,\"cu").unwrap();
    let store = FileStateStore::open(&dir).unwrap();
    for n in [3, 4] {
        store
            .record_equivocation(LOG, &format!("{{\"n\":{n}}}"))
            .unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(evidence_log(&dir)).unwrap(),
        "{\"n\":1}\n{\"n\":2,\"cu\n{\"n\":3}\n{\"n\":4}\n"
    );
}

/// The second log of the next test, and what each piece of evidence holds.
const OTHER: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const PIECE: &str = "words-of-the-evidence";

#[test]
fn tw10_evidence_that_is_not_kept_is_said_on_stderr_once_for_each_log() {
    // this test starts itself again as another process, whose stderr it reads
    if let Ok(dir) = std::env::var("TW10_DIR") {
        for _ in 0..2 {
            let store = FileStateStore::open(std::path::Path::new(&dir)).unwrap();
            for log in [LOG, OTHER, LOG, OTHER] {
                let _ = store.record_equivocation(log, PIECE);
            }
        }
        return;
    }
    let mut wrong = Vec::new();
    // the state of the first log's file; the other log's file always has room
    for (what, lines) in [("room", 0), ("full", 1), ("not a file", 1)] {
        let dir = tmp("tw10");
        match what {
            "full" => std::fs::write(evidence_log(&dir), "{}\n".repeat(100)).unwrap(),
            "not a file" => std::fs::create_dir(evidence_log(&dir)).unwrap(),
            _ => {}
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "--nocapture"])
            .arg("tw10_evidence_that_is_not_kept_is_said_on_stderr_once_for_each_log")
            .env("TW10_DIR", &dir)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        let said: Vec<&str> = err.lines().filter(|l| l.contains("evidence")).collect();
        let named = said
            .iter()
            .all(|l| l.contains(LOG) && l.contains(&format!("{LOG}.equivocation.log")));
        let more = err.contains(PIECE) || err.contains(&*dir.to_string_lossy());
        if !out.status.success() || said.len() != lines || !named || more {
            wrong.push(format!("{what}: {err}"));
        }
        let kept = std::fs::read_to_string(dir.join(format!("{OTHER}.equivocation.log")));
        if kept.unwrap().lines().count() != 4 {
            wrong.push(format!("{what}: the other log's evidence"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

// Unix only: `/dev/full` takes no byte written to it
#[cfg(target_os = "linux")]
#[test]
fn tw11_a_stderr_that_takes_nothing_does_not_stop_the_store() {
    // as in the test before, in another process
    if let Ok(dir) = std::env::var("TW11_DIR") {
        let store = FileStateStore::open(std::path::Path::new(&dir)).unwrap();
        let _ = store.record_equivocation(LOG, PIECE);
        let wrote = store.compare_and_swap(LOG, None, &state(2, 0xaa));
        std::process::exit(if wrote.is_ok() { 7 } else { 8 });
    }
    let dir = tmp("tw11");
    std::fs::write(evidence_log(&dir), "{}\n".repeat(100)).unwrap();
    let full = std::fs::File::options()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "--nocapture"])
        .arg("tw11_a_stderr_that_takes_nothing_does_not_stop_the_store")
        .env("TW11_DIR", &dir)
        .stderr(full)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(7), "{status}");
}

#[test]
fn tw12_two_full_evidence_logs_in_one_process_are_each_said() {
    // as in the tests before, in another process
    if let Ok(dir) = std::env::var("TW12_DIR") {
        let store = FileStateStore::open(std::path::Path::new(&dir)).unwrap();
        for log in [LOG, OTHER, LOG, OTHER] {
            let _ = store.record_equivocation(log, PIECE);
        }
        return;
    }
    let dir = tmp("tw12");
    for log in [LOG, OTHER] {
        let at = dir.join(format!("{log}.equivocation.log"));
        std::fs::write(at, "{}\n".repeat(100)).unwrap();
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "--nocapture"])
        .arg("tw12_two_full_evidence_logs_in_one_process_are_each_said")
        .env("TW12_DIR", &dir)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    let said = |log: &str| err.lines().filter(|l| l.contains(log)).count();
    assert_eq!((said(LOG), said(OTHER)), (1, 1), "{err}");
}
