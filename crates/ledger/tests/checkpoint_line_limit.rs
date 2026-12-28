//! Every reader of `checkpoints.log` has the same line limit: a line the bounded reader refuses, the store refuses too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::transparency_log::TransparencyLog;
use entropa_core::Probe;
use entropa_ledger::{read_raw, FileStore, LedgerStore, MemoryStore, MAX_CHECKPOINT_LINE};
use std::path::PathBuf;

/// A ledger of one record whose signed checkpoint line is padded with spaces to `len` bytes; its two files' bytes.
fn padded(tag: &str, len: usize) -> (PathBuf, Vec<u8>, Vec<u8>) {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cp-line-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    {
        let mut log = TransparencyLog::new();
        log.append(b"r");
        let key = Probe::from_signing_key_hex(&"04".repeat(32)).unwrap();
        let mut s = FileStore::open(&d).unwrap();
        s.append(b"r").unwrap();
        s.put_checkpoint(&log.checkpoint(&key, 100)).unwrap();
    }
    let file = d.join("checkpoints.log");
    let line = std::fs::read_to_string(&file).unwrap();
    let body = line.trim_end_matches('\n').strip_suffix('}').unwrap();
    let text = format!("{body}{}}}\n", " ".repeat(len - body.len() - 1));
    assert_eq!(text.len(), len + 1);
    std::fs::write(&file, &text).unwrap();
    let records = std::fs::read(d.join("records.log")).unwrap();
    (d, records, text.into_bytes())
}

#[test]
fn cl1_a_line_of_exactly_the_limit_is_read_by_every_reader() {
    let (d, records, checkpoints) = padded("at", MAX_CHECKPOINT_LINE);
    assert!(read_raw(&d).is_ok());
    assert!(FileStore::open_read_only(&d).is_ok());
    assert!(MemoryStore::from_ledger_bytes(&records, &checkpoints, b"", None).is_ok());
    assert!(FileStore::open(&d).is_ok());
}

#[test]
fn cl2_a_line_over_the_limit_is_refused_by_every_reader() {
    let (d, records, checkpoints) = padded("over", MAX_CHECKPOINT_LINE + 1);
    assert!(read_raw(&d).is_err(), "control: the bounded reader");
    assert!(FileStore::open_read_only(&d).is_err());
    assert!(MemoryStore::from_ledger_bytes(&records, &checkpoints, b"", None).is_err());
    assert!(FileStore::open(&d).is_err());
}

#[test]
fn cl3_a_carriage_return_counts_toward_the_limit_in_every_reader() {
    let (d, records, checkpoints) = padded("cr", MAX_CHECKPOINT_LINE);
    let checkpoints = String::from_utf8(checkpoints)
        .unwrap()
        .replace('\n', "\r\n");
    std::fs::write(d.join("checkpoints.log"), &checkpoints).unwrap();
    assert!(read_raw(&d).is_err(), "control: the bounded reader");
    assert!(FileStore::open_read_only(&d).is_err());
    assert!(MemoryStore::from_ledger_bytes(&records, checkpoints.as_bytes(), b"", None).is_err());
}

#[test]
fn cl4_a_record_line_ending_in_a_carriage_return_is_refused_by_every_reader() {
    let (d, records, checkpoints) = padded("crr", 20_000);
    let records = String::from_utf8(records).unwrap().replace('\n', "\r\n");
    std::fs::write(d.join("records.log"), &records).unwrap();
    assert!(read_raw(&d).is_err(), "control: the bounded reader");
    assert!(FileStore::open_read_only(&d).is_err());
    assert!(MemoryStore::from_ledger_bytes(records.as_bytes(), &checkpoints, b"", None).is_err());
}

#[test]
fn cl5_witness_lines_are_read_as_before_without_a_carriage_return() {
    let (d, _, _) = padded("wit", 20_000);
    std::fs::write(d.join("witnesses.log"), "{\"a\":1}\r\n").unwrap();
    let s = FileStore::open_read_only(&d).unwrap();
    assert_eq!(s.witnesses(), ["{\"a\":1}".to_string()]);
}
