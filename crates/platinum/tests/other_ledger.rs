//! One key may sign all ledgers of a node. A genuine ledger of that key in the folder of another one is not gone on with: the last
//! record is of a kind that ledger never holds, so nothing is written. Synthetic data, test keys.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::{CheckpointSigner, Probe};
use entropa_platinum::{
    init, log_council_with, log_evidence_with, log_with, verify_council_with, verify_evidence_with,
    verify_with,
};
use serde_json::Value;
use std::path::{Path, PathBuf};

type Log = fn(&Path, &dyn CheckpointSigner, &str) -> Result<Value, String>;
type Verify = fn(&Path, &str) -> Result<String, String>;
const LEDGERS: [(&str, Log, Verify, &str); 3] = [
    (
        "ledger",
        log_with,
        verify_with,
        r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"r","provider":"vertex","model_id":"m-1","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#,
    ),
    (
        "evidence-ledger",
        log_evidence_with,
        verify_evidence_with,
        r#"{"kind":"evidence.control_check","label":"rls_test","decision":"allow","reason":"check_passed","control":"hipaa_164_312_a1","total":25,"passed":25,"flagged":0,"detail":"synthetic","run_id":"r"}"#,
    ),
    (
        "council-ledger",
        log_council_with,
        verify_council_with,
        r#"{"label":"council_session","actor":"scheduler-agent","decision":"info","reason":"none","subject":"synthetic session","session_id":"council-1"}"#,
    ),
];

/// The two files of ledger `sub`.
fn files(d: &Path, sub: &str) -> [(PathBuf, Vec<u8>); 2] {
    ["records.log", "checkpoints.log"].map(|f| {
        let p = d.join(sub).join(f);
        (p.clone(), std::fs::read(p).unwrap())
    })
}

#[test]
fn ol1_no_ledger_goes_on_with_the_records_of_another_one_of_the_same_key() {
    let key = Probe::from_signing_key_hex(&"3b".repeat(32)).unwrap();
    let of_this_run = &Probe::spawn().pubkey_hex()[..16];
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("ol1-{of_this_run}"));
    init(&d).unwrap();
    for (sub, write, _, request) in LEDGERS {
        for _ in 0..3 {
            write(&d, &key, request).expect(sub);
        }
    }
    let own = LEDGERS.map(|(sub, ..)| files(&d, sub));
    for (i, (sub, write, verify, request)) in LEDGERS.into_iter().enumerate() {
        for (j, theirs) in own.iter().enumerate().filter(|(j, _)| *j != i) {
            for (at, other) in own[i].iter().zip(theirs) {
                std::fs::write(&at.0, &other.1).unwrap();
            }
            let put = files(&d, sub);
            let what = format!("{} in {sub}", LEDGERS[j].0);
            assert!(verify(&d, &key.pubkey_hex()).is_err(), "{what}: verify");
            // twice: the first refusal leaves nothing the second could go by
            for _ in 0..2 {
                let e = write(&d, &key, request).expect_err(&what);
                assert!(e.contains("is not a record of this ledger"), "{what}: {e}");
            }
            assert_eq!(files(&d, sub), put, "{what}: something was written");
        }
        for (p, bytes) in &own[i] {
            std::fs::write(p, bytes).unwrap();
        }
        assert_eq!(
            write(&d, &key, request).unwrap()["size"],
            4,
            "{sub}: its own files"
        );
    }
}
