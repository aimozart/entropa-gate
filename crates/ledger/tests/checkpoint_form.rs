//! A checkpoint line is taken only in the form this program writes: the same bytes, not just the same values. A line whose spacing,
//! field order, escapes or line end were changed is refused by every reader. Synthetic keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::anchor::{sign_v2, sign_v3, AnyCheckpoint};
use entropa_core::merkle::{leaf_hash, root};
use entropa_core::transparency_log::TransparencyLog;
use entropa_core::Probe;
use entropa_ledger::{read_raw, FileStore, LedgerStore, MemoryStore};
use proptest::prelude::*;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

const HEADER: &str = r#"{"log_id":"3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c","role":"evidence","format":3}"#;

/// The text of `records.log` and `checkpoints.log`: two records, a checkpoint of version `v` over each.
fn ledger(v: u8) -> (String, String) {
    let key = Probe::from_signing_key_hex(&"04".repeat(32)).unwrap();
    let (mut log, mut leaves, mut cps) = (TransparencyLog::new(), Vec::new(), String::new());
    let mut prev = [0u8; 32];
    for (i, r) in [b"r1", b"r2"].iter().enumerate() {
        log.append(*r);
        leaves.push(leaf_hash(*r));
        let (n, at) = (i as u64 + 1, 100 + i as u64);
        let top = root(&leaves).unwrap();
        cps += &match v {
            1 => serde_json::to_string(&log.checkpoint(&key, at)),
            2 => {
                let c = sign_v2(&key, n, &prev, &top, i + 1, at).unwrap();
                prev = c.chain_digest();
                serde_json::to_string(&c)
            }
            _ => {
                let c = sign_v3(&key, &[0x3c; 32], "evidence", n, &prev, &top, i + 1, at).unwrap();
                prev = c.chain_digest();
                serde_json::to_string(&c)
            }
        }
        .unwrap();
        cps.push('\n');
    }
    (
        format!("{}\n{}\n", hex::encode("r1"), hex::encode("r2")),
        cps,
    )
}
static SEQ: AtomicU64 = AtomicU64::new(0);
fn write(v: u8, records: &str, checkpoints: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "cp-form-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, SeqCst)
    ));
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("records.log"), records).unwrap();
    std::fs::write(d.join("checkpoints.log"), checkpoints).unwrap();
    if v == 3 {
        std::fs::write(d.join("ledger.id"), HEADER).unwrap();
    }
    d
}
/// What each reader says of the same files; the writer comes last, since it may repair.
fn readers(d: &Path) -> Vec<(&'static str, Result<(), String>)> {
    let b = |f: &str| std::fs::read(d.join(f)).unwrap_or_default();
    let header = std::fs::read(d.join("ledger.id")).ok();
    let e = |e| format!("{e:?}");
    vec![
        ("read_raw", read_raw(d).map(drop).map_err(e)),
        (
            "read only",
            FileStore::open_read_only(d).map(drop).map_err(e),
        ),
        (
            "from bytes",
            MemoryStore::from_ledger_bytes(
                &b("records.log"),
                &b("checkpoints.log"),
                b"",
                header.as_deref(),
            )
            .map(drop)
            .map_err(e),
        ),
        ("writer", FileStore::open(d).map(drop).map_err(e)),
    ]
}
/// The same line in other bytes, all of them with the same values.
fn rewrites(line: &str) -> Vec<(&'static str, String)> {
    let v: serde_json::Map<String, serde_json::Value> = serde_json::from_str(line).unwrap();
    let mut fields: Vec<String> = line[1..line.len() - 1]
        .split(",\"")
        .map(|f| format!("\"{}", f.trim_start_matches('"')))
        .collect();
    assert_eq!(fields.len(), v.len());
    fields.reverse();
    let hex = v["root"].as_str().unwrap();
    let escaped = format!("\\u{:04x}{}", u32::from(hex.as_bytes()[0]), &hex[1..]);
    vec![
        ("a space before the line end", format!("{line} ")),
        ("a space inside the brace", line.replacen('{', "{ ", 1)),
        ("spaces after colons", line.replace(':', ": ")),
        ("spaces after commas", line.replace(',', ", ")),
        ("a tab first", format!("\t{line}")),
        (
            "the fields in another order",
            format!("{{{}}}", fields.join(",")),
        ),
        ("an escaped letter", line.replacen(hex, &escaped, 1)),
        ("a carriage return at the line end", format!("{line}\r")),
    ]
}

#[test]
fn cf1_a_line_in_any_other_form_is_refused_by_every_reader_and_said_to_be_that() {
    let mut wrong = Vec::new();
    for v in 1..=3 {
        let (records, cps) = ledger(v);
        for (who, r) in readers(&write(v, &records, &cps)) {
            assert_eq!(r, Ok(()), "control: v{v}, {who}");
        }
        let lines: Vec<&str> = cps.lines().collect();
        for i in 0..lines.len() {
            for (what, line) in rewrites(lines[i]) {
                let mut l: Vec<&str> = lines.clone();
                l[i] = &line;
                let text = l.join("\n") + "\n";
                for (who, r) in readers(&write(v, &records, &text)) {
                    if !r.as_ref().is_err_and(|e| e.contains("not in the form")) {
                        wrong.push(format!("v{v} line {i}, {what}, {who}: {r:?}"));
                    }
                }
                // the writer that finds a cut line looks at the lines before it on another path
                let cut = format!("{text}{{\"root\":\"ab");
                let d = write(v, &records, &cut);
                let r = FileStore::open(&d).map(drop);
                if r.is_ok() {
                    wrong.push(format!(
                        "v{v} line {i}, {what}, writer with a cut line: {r:?}"
                    ));
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong: {:#?}",
        wrong.len(),
        &wrong[..wrong.len().min(20)]
    );
}

proptest! {
    /// Random edits that keep the values in most cases: what is still taken is, byte for byte, what the program writes for it.
    #[test]
    fn cf2_whatever_is_accepted_is_in_the_form_the_program_writes(
        v in 1u8..=3,
        edits in prop::collection::vec((any::<prop::sample::Index>(), 0usize..8), 0..3),
    ) {
        let (records, cps) = ledger(v);
        let mut text = cps.into_bytes();
        for (at, what) in &edits {
            // next to a structural character half of the time, where white space changes nothing
            let marks: Vec<usize> = (0..text.len()).filter(|i| b"{}:,\n".contains(&text[*i])).collect();
            let i = if what % 2 == 0 && !marks.is_empty() { marks[at.index(marks.len())] } else { at.index(text.len()) };
            match what {
                0 | 1 => text.insert(i, b' '),
                2 => text.insert(i, b'\t'),
                3 => text[i] ^= 1,
                4 => text.insert(i, b'\r'),
                5 => { text.remove(i); }
                6 => text.insert(i, b'\n'),
                _ => text[i] = text[i].to_ascii_uppercase(),
            }
        }
        let header = (v == 3).then_some(HEADER.as_bytes());
        if let Ok(s) = MemoryStore::from_ledger_bytes(records.as_bytes(), &text, b"", header) {
            let again: String = s.any_checkpoints().iter().map(|c| match c {
                AnyCheckpoint::V1(c) => serde_json::to_string(c).unwrap(),
                AnyCheckpoint::V2(c) => serde_json::to_string(c).unwrap(),
                AnyCheckpoint::V3(c) => serde_json::to_string(c).unwrap(),
            } + "\n").collect();
            prop_assert_eq!(String::from_utf8(text).unwrap(), again);
        }
    }
}
