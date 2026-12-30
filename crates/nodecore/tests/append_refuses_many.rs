//! A writer puts a checkpoint after each record, so a stop leaves at most one record without a checkpoint. When a ledger holds more
//! than one, its checkpoints were lost or another program wrote there: every append refuses it, says which file, how many records
//! and where to read on, and changes nothing. Exactly one is set aside, as before. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::transparency_log::encode_record;
use entropa_core::Probe;
use entropa_ledger::{EventFields, FileStore, Kind, LedgerError};
use entropa_nodecore::{
    append, append_record_v2, append_record_v2_to, append_v2, append_v2_to, decision_fields,
    verify_ledger, NodeError, Receipt,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("nodecore-many-{tag}-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn probe() -> Probe {
    Probe::from_signing_key_hex(&format!("{:02x}", 13u8).repeat(32)).unwrap()
}
fn fields(n: u64) -> EventFields {
    let r = format!(
        r#"{{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic question {n}","output":"SELECT {n}","run_id":"run-many-{n}","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":{n},"output_tokens":4,"cost_micro_usd":9,"ts":{}}}"#,
        1_800_000_000 + n
    );
    decision_fields(&r, &probe().pubkey_hex()).unwrap()
}
fn verify(d: &Path) -> Result<String, String> {
    verify_ledger(
        d,
        "ledger",
        |k| k == Kind::PlatinumDecision,
        &probe().pubkey_hex(),
    )
    .map_err(|e| e.to_string())
}
type Append = fn(&Path) -> Result<Receipt, NodeError>;
fn open(d: &Path) -> FileStore {
    FileStore::open(&d.join("ledger")).unwrap()
}
fn raw() -> Vec<u8> {
    encode_record("one more", Some("test")).unwrap()
}
/// Every way there is to append.
const WAYS: [(&str, Append); 5] = [
    ("append", |d| append(d, "ledger", &probe(), &fields(90))),
    ("append_v2", |d| {
        append_v2(d, "ledger", &probe(), &fields(91))
    }),
    ("append_v2_to", |d| {
        append_v2_to(&mut open(d), &probe(), &fields(92))
    }),
    ("append_record_v2", |d| {
        append_record_v2(d, "ledger", &probe(), &raw(), 1_800_000_099)
    }),
    ("append_record_v2_to", |d| {
        append_record_v2_to(&mut open(d), &probe(), &raw(), 1_800_000_099)
    }),
];
/// The same ways, the two that are given a store with the error of its opening.
const WAYS_THAT_OPEN: [(&str, Append); 5] = [
    WAYS[0],
    WAYS[1],
    ("append_v2_to", |d| {
        append_v2_to(&mut opened(d)?, &probe(), &fields(92))
    }),
    WAYS[3],
    ("append_record_v2_to", |d| {
        append_record_v2_to(&mut opened(d)?, &probe(), &raw(), 1_800_000_099)
    }),
];
fn opened(d: &Path) -> Result<FileStore, NodeError> {
    FileStore::open_to_append(&d.join("ledger")).map_err(|e| match e {
        LedgerError::Verify(m) => NodeError::Verify(m),
        e => panic!("{e:?}"),
    })
}
/// Four records, each with its checkpoint.
fn four(tag: &str) -> PathBuf {
    let d = dir(tag);
    for n in 0..4 {
        append(&d, "ledger", &probe(), &fields(n)).unwrap();
    }
    d
}
fn keep_lines(d: &Path, file: &str, n: usize) {
    let p = d.join("ledger").join(file);
    let t = std::fs::read_to_string(&p).unwrap();
    let kept: String = t.lines().take(n).map(|l| format!("{l}\n")).collect();
    std::fs::write(&p, kept).unwrap();
}
/// Every file of the ledger with its bytes, but for the empty lock file.
fn snapshot(d: &Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(d.join("ledger"))
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            let name = e.file_name().to_string_lossy().into_owned();
            (name, std::fs::read(e.path()).unwrap())
        })
        .filter(|(n, _)| n != ".lock")
        .collect();
    v.sort();
    v
}
fn refused(d: &Path, what: &str, records: usize, covered: usize, go: Append) {
    let before = snapshot(d);
    let e = match go(d) {
        Err(e) => e.to_string(),
        Ok(r) => panic!("{what}: appended, {:?}", r.set_aside),
    };
    for part in [
        "ledger/records.log".to_string(),
        format!("holds {records} records"),
        format!("covers {covered}"),
        "nothing was written".to_string(),
        "docs/RUNBOOK-FAILURES.md".to_string(),
    ] {
        assert!(e.contains(&part), "{what}: no {part:?} in {e:?}");
    }
    assert!(!e.contains(d.to_str().unwrap()), "{what}: a path in {e:?}");
    assert_eq!(snapshot(d), before, "{what}: the ledger changed");
}

#[test]
fn m1_more_than_one_record_without_a_checkpoint_is_refused_by_every_append() {
    for (name, go) in WAYS {
        for covered in [2usize, 1, 0] {
            let d = four("m1");
            keep_lines(&d, "checkpoints.log", covered);
            refused(
                &d,
                &format!("{name}, {covered} checkpoints left"),
                4,
                covered,
                go,
            );
        }
        let d = four("m1");
        let l = d.join("ledger");
        std::fs::rename(l.join("checkpoints.log"), d.join("moved-away")).unwrap();
        refused(&d, &format!("{name}, no checkpoints file"), 4, 0, go);
        assert!(!l.join("checkpoints.log").exists());
    }
}

#[test]
fn m2_exactly_one_is_set_aside_as_before_also_the_very_first() {
    for (name, go) in WAYS {
        for (records, covered) in [(4usize, 3usize), (1, 0)] {
            let d = four("m2");
            keep_lines(&d, "records.log", records);
            keep_lines(&d, "checkpoints.log", covered);
            let r = go(&d).unwrap_or_else(|e| panic!("{name}, {records} records: {e}"));
            assert_eq!(r.index as usize, covered, "{name}");
            assert_eq!(r.set_aside.len(), 1, "{name}: {:?}", r.set_aside);
        }
    }
}

#[test]
fn m3_a_writer_that_is_kept_open_goes_by_the_same_rule() {
    let d = four("m3");
    append(&d, "ledger", &probe(), &fields(4)).unwrap();
    keep_lines(&d, "checkpoints.log", 3);
    refused(&d, "the writer of this process", 5, 3, WAYS[0].1);
    // the way back: what was there before the loss
    let d = four("m3");
    let whole = std::fs::read(d.join("ledger/checkpoints.log")).unwrap();
    keep_lines(&d, "checkpoints.log", 1);
    refused(&d, "before the way back", 4, 1, WAYS[0].1);
    std::fs::write(d.join("ledger/checkpoints.log"), whole).unwrap();
    append(&d, "ledger", &probe(), &fields(5)).unwrap();
    assert_eq!(verify(&d).unwrap(), "OK records=5 checkpoints=5");
}

/// Cuts the last line of a ledger file in half.
fn cut_last_line(d: &Path, file: &str) {
    let p = d.join("ledger").join(file);
    let b = std::fs::read(&p).unwrap();
    let from = b[..b.len() - 1]
        .iter()
        .rposition(|x| *x == b'\n')
        .map_or(0, |i| i + 1);
    std::fs::write(&p, &b[..(from + b.len()) / 2]).unwrap();
}

#[test]
fn m5_a_cut_record_line_counts_and_the_look_comes_before_anything_is_moved_aside() {
    for (name, go) in WAYS_THAT_OPEN {
        // two records nobody covers, the last of them cut short: one more than a stopped writer leaves
        for covered in [2usize, 1, 0] {
            let d = four("m5");
            keep_lines(&d, "checkpoints.log", covered);
            cut_last_line(&d, "records.log");
            refused(
                &d,
                &format!("{name}, a cut record, {covered}"),
                4,
                covered,
                go,
            );
        }
        // the same when a checkpoint line is cut as well, or only that
        for cut_record in [true, false] {
            let d = four("m5");
            keep_lines(&d, "checkpoints.log", 3);
            cut_last_line(&d, "checkpoints.log");
            if cut_record {
                cut_last_line(&d, "records.log");
            }
            refused(&d, &format!("{name}, a cut checkpoint"), 4, 2, go);
        }
    }
}

#[test]
fn m5b_a_store_whose_plain_opening_moved_a_cut_record_aside_drops_no_whole_one_as_well() {
    for (name, go) in [WAYS[2], WAYS[4]] {
        let d = four("m5b");
        keep_lines(&d, "checkpoints.log", 2);
        cut_last_line(&d, "records.log");
        let whole = |d: &Path| {
            let b = std::fs::read(d.join("ledger/records.log")).unwrap();
            b.iter().filter(|x| **x == b'\n').count()
        };
        let e = match go(&d) {
            Err(e) => e.to_string(),
            Ok(r) => panic!("{name}: appended, {:?}", r.set_aside),
        };
        assert!(e.contains("RUNBOOK-FAILURES"), "{name}: {e}");
        assert!(!e.contains(d.to_str().unwrap()), "{name}: a path in {e:?}");
        assert_eq!(whole(&d), 3, "{name}: a whole record is gone");
    }
}

#[test]
fn m6_what_a_stopped_writer_leaves_is_still_repaired() {
    for (name, go) in WAYS_THAT_OPEN {
        // a cut record and nothing else; one whole record and a cut checkpoint over it
        for file in ["records.log", "checkpoints.log"] {
            for records in [4usize, 1] {
                let d = four("m6");
                keep_lines(&d, "records.log", records);
                keep_lines(&d, "checkpoints.log", records);
                if file == "records.log" {
                    keep_lines(&d, "checkpoints.log", records - 1);
                }
                cut_last_line(&d, file);
                let what = format!("{name}, {file}, {records}");
                let r = go(&d).unwrap_or_else(|e| panic!("{what}: {e}"));
                assert_eq!(r.index as usize, records - 1, "{what}");
                let aside = usize::from(file == "checkpoints.log");
                assert_eq!(r.set_aside.len(), aside, "{what}: {:?}", r.set_aside);
                assert_eq!(r.repairs.len(), 1, "{what}: {:?}", r.repairs);
            }
        }
    }
}

// Unix only: file modes
#[cfg(unix)]
#[test]
fn m4_appends_whose_checkpoint_cannot_be_written_never_leave_more_than_one() {
    use std::os::unix::fs::PermissionsExt;
    for (name, go) in [WAYS[0], WAYS[1], WAYS[2]] {
        let d = four("m4");
        let p = d.join("ledger/checkpoints.log");
        let mode = |m| std::fs::set_permissions(&p, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o444);
        if std::fs::OpenOptions::new().append(true).open(&p).is_ok() {
            return; // a user no file mode stops
        }
        for _ in 0..3 {
            assert!(go(&d).is_err(), "{name}");
            let n = std::fs::read_to_string(d.join("ledger/records.log")).unwrap();
            assert_eq!(n.lines().count(), 5, "{name}");
        }
        mode(0o644);
        assert_eq!(go(&d).unwrap().index, 4, "{name}");
        assert_eq!(verify(&d).unwrap(), "OK records=5 checkpoints=5", "{name}");
    }
}
