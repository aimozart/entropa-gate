//! `verify` refuses a ledger in which one byte of the records or of the checkpoints was changed, added or taken away, wherever it
//! stands. Synthetic keys and data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_ledger::{Kind, LedgerStore, MemoryStore};
use entropa_nodecore::{append, append_v2, evidence_event, verify_store};
use std::path::PathBuf;

/// The bytes of the records and of the checkpoints of a ledger of two events, with v1 or v2 checkpoints, and its key.
fn ledger(v1: bool) -> ([Vec<u8>; 2], String) {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("changed-byte-{v1}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let key = Probe::from_signing_key_hex(&"04".repeat(32)).unwrap();
    for i in 0..2 {
        let f = evidence_event(&format!(r#"{{"kind":"evidence.policy","label":"policy_verdict","decision":"allow","reason":"within_limits","control":"hitrust_01_access_control","total":1,"passed":1,"flagged":0,"detail":"d","run_id":"{i:064x}","ts":{}}}"#, 1_800_000_000 + i), &key.pubkey_hex()).unwrap();
        if v1 {
            append(&d, "l", &key, &f).unwrap();
        } else {
            append_v2(&d, "l", &key, &f).unwrap();
        }
    }
    let read = |f: &str| std::fs::read(d.join("l").join(f)).unwrap();
    (
        [read("records.log"), read("checkpoints.log")],
        key.pubkey_hex(),
    )
}
fn verify(files: &[Vec<u8>; 2], pk: &str) -> Result<String, String> {
    let s = MemoryStore::from_ledger_bytes(&files[0], &files[1], b"", None)
        .map_err(|e| format!("{e:?}"))?;
    assert!(s.len() <= 3);
    verify_store(&s, Kind::is_evidence, pk).map_err(|e| e.to_string())
}

#[test]
fn cb1_one_changed_byte_anywhere_is_refused() {
    let mut taken = Vec::new();
    let mut tried = 0;
    for v1 in [true, false] {
        let (good, pk) = ledger(v1);
        assert_eq!(verify(&good, &pk).unwrap(), "OK records=2 checkpoints=2");
        for (f, name) in ["records", "checkpoints"].iter().enumerate() {
            let n = good[f].len();
            for i in 0..n {
                // all of the ends of the lines and of every field; inside the long runs of hex one in 41 (a prime)
                let near = |j: usize| good[f].get(j).is_none_or(|b| !b.is_ascii_hexdigit());
                let edge = (i.saturating_sub(2)..=i + 2).any(near) || i < 3;
                if !edge && i % 41 != 0 {
                    continue;
                }
                let mut try_one = |what: &str, change: &dyn Fn(&mut Vec<u8>)| {
                    let mut files = good.clone();
                    change(&mut files[f]);
                    if files[f] != good[f] {
                        tried += 1;
                        if let Ok(v) = verify(&files, &pk) {
                            taken.push(format!("v1 {v1}, {name} byte {i} {what}: {v}"));
                        }
                    }
                };
                try_one("with its lowest bit changed", &|b| b[i] ^= 1);
                try_one("in the other case", &|b| b[i] ^= 0x20);
                try_one("gone", &|b| {
                    b.remove(i);
                });
                try_one("doubled", &|b| b.insert(i, b[i]));
                try_one("after a space", &|b| b.insert(i, b' '));
                try_one("after a line end", &|b| b.insert(i, b'\n'));
            }
        }
    }
    println!("{tried} changes tried, {} taken", taken.len());
    assert!(
        taken.is_empty(),
        "{} taken: {:#?}",
        taken.len(),
        &taken[..taken.len().min(12)]
    );
}
