//! `work export` while a writer appends: a copy taken in the middle of an append waits for the append to end, so it verifies; a
//! ledger left half written by a writer that died is copied as it is, nothing cut or added. Test keys only; no network.
#![cfg_attr(unix, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
#[cfg(unix)]
use entropa_core::Probe;
#[cfg(unix)]
use entropa_gate::keys;
#[cfg(unix)]
use entropa_gate::work::{configure, export_work, record_work, set_revocations, verify_work};
#[cfg(unix)]
use entropa_ledger::Handle;
#[cfg(unix)]
use entropa_tokens::{empty_revocations, issue_a, Claims, Tier};
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
const NOW: u64 = 1_700_000_000;
#[cfg(unix)]
const LOGS: [&str; 2] = ["records.log", "checkpoints.log"];

/// A node with two work records: its directory, and the two ledger files after the first and after the second record.
#[cfg(unix)]
fn two_records(top: &Path) -> (PathBuf, [Vec<u8>; 2], [Vec<u8>; 2]) {
    let dir = top.join("node");
    keys::init(&dir).unwrap();
    let issuer = Probe::spawn();
    let subjects = [("bob", Handle::BuilderAgent)];
    configure(&dir, &issuer.pubkey_hex(), "synthetic-audience", &subjects).unwrap();
    set_revocations(&dir, &empty_revocations(&issuer, NOW)).unwrap();
    let claims = Claims {
        token_id: format!("{:032x}", 2),
        subject: "bob".into(),
        tier: Tier::T1,
        corpora: vec![],
        actions: vec!["record:finding".into()],
        spend_cap: 0,
        rate_cap: 120,
        not_before: NOW - 60,
        expiry: NOW + 86_400,
        audience: "synthetic-audience".into(),
        parent: None,
    };
    let token = issue_a(&issuer, &claims).unwrap();
    let mut after = Vec::new();
    for i in 1..=2 {
        let request = format!(r#"{{"event":"finding","finding_id":"f-{i}","severity":"low"}}"#);
        record_work(&dir, &token, &request, NOW + i).unwrap();
        after.push(LOGS.map(|f| std::fs::read(dir.join("work").join(f)).unwrap()));
    }
    let second = after.pop().unwrap();
    (dir, after.pop().unwrap(), second)
}

/// The moments an append of the second record passes through: what the two files hold.
#[cfg(unix)]
fn moments(first: &[Vec<u8>; 2], second: &[Vec<u8>; 2]) -> Vec<(&'static str, [Vec<u8>; 2])> {
    let half = |i: usize| second[i][..(first[i].len() + second[i].len()) / 2].to_vec();
    vec![
        ("half a record line", [half(0), first[1].clone()]),
        (
            "a record without its checkpoint",
            [second[0].clone(), first[1].clone()],
        ),
        ("half a checkpoint line", [second[0].clone(), half(1)]),
    ]
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ew1_an_export_in_the_middle_of_an_append_waits_for_its_end() {
    let t = tempfile::tempdir().unwrap();
    let (dir, first, second) = two_records(t.path());
    let put = |files: &[Vec<u8>; 2]| {
        for (f, bytes) in LOGS.iter().zip(files) {
            std::fs::write(dir.join("work").join(f), bytes).unwrap();
        }
    };
    let mut wrong = Vec::new();
    for (n, (what, files)) in moments(&first, &second).into_iter().enumerate() {
        // on a busy machine the stand-in for the writer may come too late: that round says nothing and is done again
        let mut judged = false;
        for round in 0..20 {
            put(&files);
            let out = t.path().join(format!("out-{n}-{round}"));
            let start = Instant::now();
            let ended = std::thread::scope(|s| {
                let writer = s.spawn(|| {
                    std::thread::sleep(Duration::from_millis(40));
                    // the rest of each file, appended as a writer does: the record line first
                    for (i, f) in LOGS.iter().enumerate() {
                        let mut o = std::fs::OpenOptions::new();
                        let mut log = o.append(true).open(dir.join("work").join(f)).unwrap();
                        log.write_all(&second[i][files[i].len()..]).unwrap();
                    }
                    start.elapsed()
                });
                export_work(&dir, &out).unwrap();
                writer.join().unwrap()
            });
            if ended > Duration::from_millis(120) {
                continue;
            }
            judged = true;
            match verify_work(&out) {
                Ok(v) if v.starts_with("OK records=2 checkpoints=2") => {}
                other => wrong.push(format!("{what}: {other:?}")),
            }
            break;
        }
        assert!(judged, "{what}: the machine is too busy to judge");
    }
    assert!(wrong.is_empty(), "{} of 3 wrong: {wrong:#?}", wrong.len());
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn ew2_a_ledger_that_stays_half_written_is_copied_as_it_is_and_soon() {
    let t = tempfile::tempdir().unwrap();
    let (dir, first, second) = two_records(t.path());
    let ahead = (
        "a checkpoint ahead of its records",
        [first[0].clone(), second[1].clone()],
    );
    for (n, (what, files)) in moments(&first, &second)
        .into_iter()
        .chain([ahead])
        .enumerate()
    {
        for (f, bytes) in LOGS.iter().zip(&files) {
            std::fs::write(dir.join("work").join(f), bytes).unwrap();
        }
        let out = t.path().join(format!("out-{n}"));
        let start = Instant::now();
        export_work(&dir, &out).unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "{what}: waits too long"
        );
        let copied = LOGS.map(|f| std::fs::read(out.join("work").join(f)).unwrap());
        assert!(
            copied == files,
            "{what}: the copy is not what the node holds"
        );
        assert!(verify_work(&out).is_err(), "{what}: verifies");
    }
}

// Unix only: makes a node key, a named pipe and a link
#[cfg(unix)]
#[test]
fn ew3_a_file_that_becomes_a_pipe_or_a_broken_link_between_two_reads_is_refused_and_nothing_is_written(
) {
    let t = tempfile::tempdir().unwrap();
    let (_, first, second) = two_records(t.path());
    // an append under way: the first read is not taken, so there is a second one
    let under_way = [second[0].clone(), first[1].clone()];
    let mut wrong = Vec::new();
    for name in ["records.log", "checkpoints.log", "witnesses.log"] {
        for kind in ["a pipe", "a broken link"] {
            let what = format!("{name} becomes {kind}");
            let mut judged = false;
            for round in 0..20 {
                let dir = t.path().join(format!("{what} {round}"));
                std::fs::create_dir_all(dir.join("work")).unwrap();
                std::fs::copy(t.path().join("node/node.pub"), dir.join("node.pub")).unwrap();
                for (f, bytes) in LOGS.iter().zip(&under_way) {
                    std::fs::write(dir.join("work").join(f), bytes).unwrap();
                }
                let other = dir.join("other");
                if kind == "a pipe" {
                    let made = std::process::Command::new("mkfifo").arg(&other).status();
                    assert!(made.unwrap().success());
                } else {
                    std::os::unix::fs::symlink("nowhere", &other).unwrap();
                }
                let out = dir.join("out");
                let (tx, rx) = std::sync::mpsc::channel();
                let start = Instant::now();
                let (from, to) = (dir.clone(), out.clone());
                // not joined: an export that waits for the pipe never ends
                std::thread::spawn(move || {
                    tx.send(export_work(&from, &to).map_err(|e| e.to_string()))
                });
                std::thread::sleep(Duration::from_millis(40));
                std::fs::rename(&other, dir.join("work").join(name)).unwrap();
                if start.elapsed() > Duration::from_millis(120) {
                    continue;
                }
                judged = true;
                match rx.recv_timeout(Duration::from_secs(20)) {
                    Ok(Err(e)) if e.contains(name) => {}
                    Err(_) => wrong.push(format!("{what}: waited for")),
                    other => wrong.push(format!("{what}: {other:?}")),
                }
                if out.exists() {
                    wrong.push(format!("{what}: something was written"));
                }
                break;
            }
            assert!(judged, "{what}: the machine is too busy to judge");
        }
    }
    assert!(wrong.is_empty(), "{} wrong: {wrong:#?}", wrong.len());
}
