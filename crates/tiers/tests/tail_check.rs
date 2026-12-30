//! What may stand after the last checkpoint when a writer opens its ledger: at most one record, and that one is an event this
//! writer signed itself, as it writes it, that no checkpoint covers yet (what a stop between the record line and its checkpoint
//! leaves). Anything else is refused by the append and by the repair, and nothing is written. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_ledger::{
    evidence_fields, ControlCode, Decision, EventFields, EvidenceRecord, Kind, LabelCode,
    ReasonCode,
};
use entropa_tiers::append::{Failpoint, IncrementalLedger};
use std::path::{Path, PathBuf};

fn seed_probe(tag: &str) -> Probe {
    Probe::from_signing_key_hex(&hex::encode(
        blake3::hash(format!("tail-check-{tag}").as_bytes()).as_bytes(),
    ))
    .unwrap()
}
fn dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |t| t.as_nanos());
    let d = std::env::temp_dir().join(format!("tail-check-{tag}-{}-{nanos}", std::process::id()));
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

fn put(d: &Path, name: &str, text: &str) {
    std::fs::write(d.join("evidence-ledger").join(name), text).unwrap();
}
fn verified(d: &Path, tag: &str) -> Result<String, String> {
    entropa_platinum::verify_evidence_with(d, &seed_probe(tag).pubkey_hex())
}
/// The append and the repair both refuse the ledger, ask for a person, and leave both files as they are.
fn refused(d: &Path, tag: &str, what: &str) {
    refused_and_untouched(d, tag, what);
    let before = files(d);
    let e = writer(d, tag)
        .append_event(&fields(9, &key_id(tag)))
        .unwrap_err();
    assert!(e.contains("a person must look at it"), "{what}: {e}");
    let r = writer(d, tag).repair();
    assert!(r.is_err(), "{what}: the repair took it: {r:?}");
    assert_eq!(files(d), before, "{what}: the repair changed the files");
}
/// The line of `fields(i)` signed by the key of `tag`, as the writer writes it, under `label`.
fn line(i: u64, tag: &str, label: &str) -> String {
    let e = entropa_ledger::sign_event(&seed_probe(tag), &fields(i, &key_id(tag))).unwrap();
    let payload = entropa_ledger::encode_event(&e).unwrap();
    hex::encode(entropa_core::transparency_log::encode_record(&payload, Some(label)).unwrap())
}

#[test]
fn tc1_a_record_that_is_already_covered_is_refused_after_the_last_checkpoint() {
    for again in [0usize, 1, 3] {
        for upper in [false, true] {
            let d = four("tc1");
            let (r, _) = files(&d);
            let l = r.lines().nth(again).unwrap();
            let l = if upper {
                l.to_uppercase()
            } else {
                l.to_string()
            };
            put(&d, "records.log", &format!("{r}{l}\n"));
            refused(
                &d,
                "tc1",
                &format!("record {again} again, upper case {upper}"),
            );
        }
    }
}

#[test]
fn tc2_a_line_that_is_not_an_event_as_this_writer_writes_it_is_refused() {
    let good = line(4, "tc2", "evidence.policy");
    let cases = [
        ("no event", hex::encode(b"anything")),
        ("an empty line", String::new()),
        ("another label", line(4, "tc2", "evidence.other")),
        (
            "signed by another key",
            line(4, "tc2-other", "evidence.policy"),
        ),
        ("one byte more", format!("{good}00")),
        ("the last byte cut", good[..good.len() - 2].to_string()),
    ];
    for (what, l) in cases {
        let d = four("tc2");
        let (r, _) = files(&d);
        put(&d, "records.log", &format!("{r}{l}\n"));
        refused(&d, "tc2", what);
    }
}

#[test]
fn tc3_two_records_after_the_last_checkpoint_are_refused_and_one_is_covered_again() {
    let d = four("tc3");
    let (_, c) = files(&d);
    let lines: Vec<&str> = c.lines().collect();
    put(
        &d,
        "checkpoints.log",
        &format!("{}\n{}\n", lines[0], lines[1]),
    );
    refused(&d, "tc3", "two of its own records without a checkpoint");
    put(
        &d,
        "checkpoints.log",
        &format!("{}\n{}\n{}\n", lines[0], lines[1], lines[2]),
    );
    assert_eq!(writer(&d, "tc3").repair(), Ok(true));
    assert_eq!(verified(&d, "tc3").unwrap(), "OK records=4 checkpoints=4");
}

#[test]
fn tc4_records_without_any_checkpoint_are_refused_unless_there_is_exactly_one() {
    for keep in [vec![0usize, 1, 2, 3], vec![0, 3], vec![1, 2]] {
        for gone in [false, true] {
            let d = four("tc4");
            let (r, _) = files(&d);
            let l: Vec<&str> = r.lines().collect();
            let kept: String = keep.iter().map(|i| format!("{}\n", l[*i])).collect();
            put(&d, "records.log", &kept);
            put(&d, "checkpoints.log", "");
            if gone {
                let e = d.join("evidence-ledger");
                std::fs::rename(e.join("checkpoints.log"), e.join("moved-away")).unwrap();
                let got = writer(&d, "tc4").append_event(&fields(9, &key_id("tc4")));
                assert!(
                    got.is_err(),
                    "records {keep:?}, no checkpoints file: {got:?}"
                );
                assert!(writer(&d, "tc4").repair().is_err());
                assert!(!e.join("checkpoints.log").exists(), "a file was made");
                let now = std::fs::read_to_string(e.join("records.log")).unwrap();
                assert_eq!(now, kept, "the records changed");
            } else {
                refused(&d, "tc4", &format!("records {keep:?}, no checkpoint"));
            }
        }
    }
}

#[test]
fn tc5_a_writer_already_open_goes_by_the_same_rule() {
    let d = four("tc5");
    let w = writer(&d, "tc5");
    assert_eq!(w.append_event(&fields(4, &key_id("tc5"))), Ok(4));
    let (r, _) = files(&d);
    put(
        &d,
        "records.log",
        &format!("{r}{}\n", r.lines().next().unwrap()),
    );
    let before = files(&d);
    let got = w.append_event(&fields(5, &key_id("tc5")));
    assert!(got.is_err(), "taken by the open writer: {got:?}");
    assert_eq!(files(&d), before);
}

// ---- a real process that ends between the record line and its checkpoint; the child side runs only when named
#[test]
fn child_ends_after_the_record_line() {
    let Ok(d) = std::env::var("TAIL_CHILD_DIR") else {
        return;
    };
    let n: u64 = std::env::var("TAIL_CHILD_N").unwrap().parse().unwrap();
    let w = writer(Path::new(&d), "tc6").with_failpoint(Failpoint::AbortAfterRecord);
    let _ = w.append_event(&fields(n, &key_id("tc6")));
}
#[test]
fn tc6_a_killed_writer_leaves_a_ledger_the_next_one_repairs_first_append_or_later() {
    for before in [0u64, 1, 4] {
        for by_repair in [false, true] {
            let d = dir("tc6");
            for i in 0..before {
                writer(&d, "tc6")
                    .append_event(&fields(i, &key_id("tc6")))
                    .unwrap();
            }
            let ended = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["child_ends_after_the_record_line", "--exact"])
                .env("TAIL_CHILD_DIR", &d)
                .env("TAIL_CHILD_N", before.to_string())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(!ended.success(), "the child was to be killed");
            assert!(verified(&d, "tc6").is_err(), "a record has no checkpoint");
            let mut n = before + 1;
            if by_repair {
                assert_eq!(writer(&d, "tc6").repair(), Ok(true), "after {before}");
            } else {
                let got = writer(&d, "tc6").append_event(&fields(7, &key_id("tc6")));
                assert_eq!(got, Ok(n as usize), "after {before}");
                n += 1;
            }
            let out = verified(&d, "tc6").unwrap();
            assert_eq!(out, format!("OK records={n} checkpoints={n}"));
        }
    }
}
