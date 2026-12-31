//! Before an appender trusts the ledger it finds on disk, the last checkpoint must sign the records it covers: its root is
//! recomputed from those records and its signature checked with the writer's own key. A records file changed under it, a
//! checkpoint by another key or a damaged signature is refused (nothing is written), so an edit is never signed into the
//! history. A good ledger left by an earlier writer still takes appends. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_ledger::{
    evidence_fields, ControlCode, Decision, EventFields, EvidenceRecord, Kind, LabelCode,
    ReasonCode,
};
use entropa_tiers::append::IncrementalLedger;
use std::path::{Path, PathBuf};

fn seed_probe(tag: &str) -> Probe {
    Probe::from_signing_key_hex(&hex::encode(
        blake3::hash(format!("append-check-{tag}").as_bytes()).as_bytes(),
    ))
    .unwrap()
}
fn dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |t| t.as_nanos());
    let d = std::env::temp_dir().join(format!("append-check-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(d.join("evidence-ledger")).unwrap();
    d
}
fn fields(i: u64, key_id: &str) -> EventFields {
    let detail = format!("detail-{i}");
    let run = format!("{i:064x}");
    evidence_fields(&EvidenceRecord {
        kind: Kind::parse("evidence.policy").unwrap(),
        label: LabelCode::parse("policy_verdict").unwrap(),
        decision: Decision::Allow,
        reason: ReasonCode::parse("within_limits").unwrap(),
        control: ControlCode::parse("hitrust_01_access_control").unwrap(),
        total: 1,
        passed: 1,
        flagged: 0,
        detail: &detail,
        run_id: &run,
        ts: 1_800_000_000 + i,
        key_id: key_id.to_string(),
    })
    .unwrap()
}
fn key_id(tag: &str) -> String {
    entropa_approvals::key_id(&seed_probe(tag).pubkey_hex())
}
fn writer(d: &Path, tag: &str) -> IncrementalLedger {
    IncrementalLedger::new(d.to_path_buf(), Box::new(seed_probe(tag)))
}
fn files(d: &Path) -> (String, String) {
    let l = d.join("evidence-ledger");
    (
        std::fs::read_to_string(l.join("records.log")).unwrap(),
        std::fs::read_to_string(l.join("checkpoints.log")).unwrap(),
    )
}
/// Four events written by one writer, which is then dropped.
fn four(tag: &str) -> PathBuf {
    let d = dir(tag);
    let w = writer(&d, tag);
    for i in 0..4 {
        w.append_event(&fields(i, &key_id(tag))).unwrap();
    }
    d
}
fn refused_and_untouched(d: &Path, tag: &str, what: &str) {
    let before = files(d);
    let r = writer(d, tag).append_event(&fields(9, &key_id(tag)));
    assert!(r.is_err(), "{what}: the append was taken: {r:?}");
    assert_eq!(files(d), before, "{what}: the files changed");
}

#[test]
fn ac1_an_old_record_changed_on_disk_is_refused_not_signed() {
    let d = four("ac1");
    let p = d.join("evidence-ledger/records.log");
    let lines: Vec<String> = std::fs::read_to_string(&p)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    // record 1 replaced by a copy of record 2: valid hex, valid record, wrong history
    let edited = [&lines[0], &lines[2], &lines[2], &lines[3]]
        .iter()
        .map(|l| format!("{l}\n"))
        .collect::<String>();
    std::fs::write(&p, edited).unwrap();
    refused_and_untouched(&d, "ac1", "an edited record");
}

#[test]
fn ac2_a_last_checkpoint_signed_by_another_key_is_refused() {
    let d = four("ac2");
    // the same ledger opened by a writer with another key
    let before = files(&d);
    let r = writer(&d, "ac2-other").append_event(&fields(9, &key_id("ac2-other")));
    assert!(r.is_err(), "a checkpoint by another key was trusted: {r:?}");
    assert_eq!(files(&d), before, "the files changed");
}

#[test]
fn ac3_a_damaged_checkpoint_signature_is_refused() {
    let d = four("ac3");
    let p = d.join("evidence-ledger/checkpoints.log");
    let text = std::fs::read_to_string(&p).unwrap();
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    let last = lines.pop().unwrap();
    let mut cp: serde_json::Value = serde_json::from_str(&last).unwrap();
    let sig = cp["signature"].as_str().unwrap().to_string();
    let flipped = if sig.ends_with('0') { "1" } else { "0" };
    cp["signature"] = serde_json::json!(format!("{}{flipped}", &sig[..sig.len() - 1]));
    lines.push(serde_json::to_string(&cp).unwrap());
    std::fs::write(
        &p,
        lines.iter().map(|l| format!("{l}\n")).collect::<String>(),
    )
    .unwrap();
    refused_and_untouched(&d, "ac3", "a damaged signature");
}

#[test]
fn ac4_a_good_ledger_left_by_an_earlier_writer_still_takes_appends() {
    let d = four("ac4");
    let w = writer(&d, "ac4");
    assert_eq!(w.append_event(&fields(4, &key_id("ac4"))), Ok(4));
    entropa_platinum::verify_evidence_with(&d, &seed_probe("ac4").pubkey_hex()).unwrap();
}

// Unix only: makes symbolic links and named pipes
#[cfg(unix)]
#[test]
fn ac5_a_link_or_a_pipe_in_place_of_a_lock_file_is_refused_and_no_file_is_made_elsewhere() {
    let mut wrong = Vec::new();
    for lock in [".append.lock", ".lock"] {
        for what in ["link", "pipe"] {
            let d = dir("ac5");
            let (at, outside) = (d.join("evidence-ledger").join(lock), d.join("outside"));
            if what == "link" {
                std::os::unix::fs::symlink(&outside, &at).unwrap();
            } else {
                let made = std::process::Command::new("mkfifo").arg(&at).status();
                assert!(made.unwrap().success());
            }
            let (tx, rx) = std::sync::mpsc::channel();
            // a thread that waits on the pipe for ever ends with the test process
            std::thread::spawn(move || {
                tx.send(writer(&d, "ac5").append_event(&fields(0, &key_id("ac5"))))
            });
            match rx.recv_timeout(std::time::Duration::from_secs(5)) {
                Err(_) => wrong.push(format!("{what} at {lock}: still waiting after 5 s")),
                Ok(Ok(_)) => wrong.push(format!("{what} at {lock}: appended")),
                Ok(Err(_)) => {}
            }
            if outside.exists() {
                wrong.push(format!("{what} at {lock}: a file made elsewhere"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn ac6_many_first_appends_at_once_to_a_ledger_without_lock_files_are_all_taken() {
    let mut wrong = Vec::new();
    for _ in 0..30 {
        let d = dir("ac6");
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|s| {
            let all: Vec<_> = (0..8)
                .map(|i| {
                    let (d, start) = (&d, &start);
                    s.spawn(move || {
                        let (w, f) = (writer(d, "ac6"), fields(i, &key_id("ac6")));
                        start.wait();
                        w.append_event(&f)
                    })
                })
                .collect();
            wrong.extend(all.into_iter().filter_map(|h| h.join().unwrap().err()));
        });
    }
    assert!(wrong.is_empty(), "{}: {:?}", wrong.len(), wrong.first());
}

#[test]
fn ac7_a_checkpoint_line_in_another_form_or_with_other_fields_is_refused_wherever_it_stands() {
    let mut wrong = Vec::new();
    for i in 0..4 {
        for what in 0..5 {
            let d = four("ac7");
            let p = d.join("evidence-ledger/checkpoints.log");
            let text = std::fs::read_to_string(&p).unwrap();
            let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
            lines[i] = match what {
                0 => format!("{} ", lines[i]),
                1 => lines[i].replace(':', ": "),
                2 => format!("{}\r", lines[i]),
                3 => lines[i].replacen('{', "{\"note\":1,", 1),
                _ => lines[i].replacen('{', "{\"size\":1,", 1),
            };
            std::fs::write(&p, lines.join("\n") + "\n").unwrap();
            let before = files(&d);
            let r = writer(&d, "ac7").append_event(&fields(9, &key_id("ac7")));
            if r.is_ok() || files(&d) != before {
                wrong.push(format!("line {i}, change {what}: {r:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{} wrong: {wrong:#?}", wrong.len());
}

/// What an open writer has checked once is remembered by its content, not by its place or length: a line changed among the checked
/// ones is refused by the same writer, and taken again when it is put back.
#[test]
fn ac8_a_line_changed_among_those_an_open_writer_has_checked_is_refused_by_that_writer() {
    for i in 0..7 {
        for what in 0..3 {
            let name = format!("line {i}, change {what}");
            let d = four("ac8");
            let k = key_id("ac8");
            let (a, b) = (writer(&d, "ac8"), writer(&d, "ac8"));
            // `a` checks the lines there are, twice, and has never seen the last one
            b.append_event(&fields(4, &k)).unwrap();
            assert!(!a.repair().unwrap(), "{name}");
            b.append_event(&fields(5, &k)).unwrap();
            assert!(!a.repair().unwrap(), "{name}");
            b.append_event(&fields(6, &k)).unwrap();
            let p = d.join("evidence-ledger/checkpoints.log");
            let text = std::fs::read_to_string(&p).unwrap();
            let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
            lines[i] = match what {
                // the same length
                0 => lines[i].replacen("\"size\"", "\"sizf\"", 1),
                1 => format!(" {}", lines[i].replacen("\"timestamp\"", "\"timestam\"", 1)),
                // another length
                _ => format!("{} ", lines[i]),
            };
            let changed = lines.join("\n") + "\n";
            assert_eq!(changed.len() == text.len(), what < 2, "{name}");
            std::fs::write(&p, &changed).unwrap();
            let before = files(&d);
            let r = a.append_event(&fields(9, &k));
            assert!(r.is_err(), "{name}: {r:?}");
            assert_eq!(files(&d), before, "{name}");
            assert!(a.append_event(&fields(9, &k)).is_err(), "{name}: once more");
            std::fs::write(&p, &text).unwrap();
            assert_eq!(a.append_event(&fields(9, &k)), Ok(7), "{name}: put back");
        }
    }
}
