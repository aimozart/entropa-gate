//! L3: a file lock needs a handle opened for reading or writing: on Windows the lock call (LockFileEx) refuses a handle opened
//! append-only, so a lock file opened that way can never be locked there. Every file that takes a file lock is listed here, and the
//! writer lock file `.append.lock` is opened with read and write access, never append-only, everywhere in the workspace (product code
//! and tests). Source scan; runs on every platform.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::path::{Path, PathBuf};

fn rust_files(d: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(d) else {
        return;
    };
    for e in rd {
        let p = e.unwrap().path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// Every `OpenOptions::new()` ... `.open(...)` chain in `text`, as one string each.
fn open_chains(text: &str) -> Vec<String> {
    let mut out = vec![];
    let mut rest = text;
    while let Some(i) = rest.find("OpenOptions::new()") {
        let tail = &rest[i..];
        let end = tail.find(".open(").map_or(tail.len(), |j| {
            j + tail[j..].find(')').map_or(tail.len() - j, |k| k + 1)
        });
        out.push(tail[..end].to_string());
        rest = &tail[end..];
    }
    out
}

#[test]
fn l3_the_writer_lock_file_is_opened_for_reading_and_writing_and_is_the_only_file_lock() {
    let root = crates_dir();
    let mut files = vec![];
    rust_files(&root, &mut files);
    let this_file = Path::new(file!()).file_name().unwrap();
    let mut lockers = vec![];
    let mut bad = vec![];
    for f in &files {
        if f.file_name() == Some(this_file) {
            continue;
        }
        let text = std::fs::read_to_string(f).unwrap();
        let rel = f
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let calls: usize = ["try_lock()", "try_lock_shared()", ".lock_shared()"]
            .iter()
            .map(|w| text.matches(w).count())
            .sum();
        // the one exception, pinned by count: the detector runner holds exactly 2 try_lock calls, on a Mutex (in memory, not a
        // file lock); a third call there, or a call in any other file, still counts as a file lock
        let allowed = if rel == "detector-runtime/src/lib.rs" {
            2
        } else {
            0
        };
        if calls > allowed && !rel.ends_with("tests/lock_open_mode.rs") {
            lockers.push(rel.clone());
        }
        for c in open_chains(&text) {
            if c.contains(".append.lock")
                && (c.contains(".append(true)")
                    || !c.contains(".read(true)")
                    || !c.contains(".write(true)"))
            {
                bad.push(format!(
                    "{rel}: {}",
                    c.split_whitespace().collect::<Vec<_>>().join(" ")
                ));
            }
        }
    }
    lockers.sort();
    // a new file lock elsewhere must be added here on purpose, and then meets the same rule
    assert_eq!(
        lockers,
        vec!["tiers/src/append.rs".to_string()],
        "file locks in the workspace"
    );
    assert!(
        bad.is_empty(),
        "the writer lock file is opened without read and write access, or append-only:\n{}",
        bad.join("\n")
    );
}
