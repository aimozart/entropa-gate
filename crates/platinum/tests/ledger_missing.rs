//! A ledger folder that is there but does not open as one is an error for verify, export and the witness sync, never an empty ledger;
//! only a folder that is not there at all is one that has not been started. Synthetic keys only; nothing is sent.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_platinum::{export_built, init, log_with, node_signer, plan_sync, verify_with};
use std::path::PathBuf;

const DEC: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"run-ro","provider":"vertex","model_id":"m-1","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;

fn node(tag: &str) -> (PathBuf, String) {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("missing-{tag}-{}-{nanos}", std::process::id()));
    init(&d).unwrap();
    let signer = node_signer(&d).unwrap();
    log_with(&d, &*signer, DEC).unwrap();
    let pk = signer.pubkey_hex();
    (d, pk)
}
fn urls() -> Vec<String> {
    vec!["http://127.0.0.1:9/w".to_string()]
}

// Unix only: makes symbolic links
#[cfg(unix)]
#[test]
fn ml1_a_ledger_that_is_there_but_does_not_open_is_an_error_for_every_reader() {
    use std::os::unix::fs::symlink;
    let mut wrong = Vec::new();
    for what in [
        "a link to nothing",
        "a plain file",
        "its files are links to nothing",
    ] {
        let (d, pk) = node("ml1");
        let l = d.join("ledger");
        if what.starts_with("its files") {
            for f in ["records.log", "checkpoints.log"] {
                std::fs::remove_file(l.join(f)).unwrap();
                symlink("nowhere", l.join(f)).unwrap();
            }
        } else {
            std::fs::rename(&l, d.join("away")).unwrap();
            match what {
                "a plain file" => std::fs::write(&l, "").unwrap(),
                _ => symlink("nowhere", &l).unwrap(),
            }
        }
        if let Ok(v) = verify_with(&d, &pk) {
            wrong.push(format!("{what}, verify: {v}"));
        }
        if let Ok(v) = export_built(&d, "ledger", "OK".into(), &pk) {
            wrong.push(format!(
                "{what}, export: {} records",
                v["records"].as_array().unwrap().len()
            ));
        }
        if plan_sync(&l, &urls()).is_ok() {
            wrong.push(format!("{what}, witness sync: nothing to send"));
        }
    }
    assert!(wrong.is_empty(), "{} wrong: {wrong:#?}", wrong.len());
}

#[test]
fn ml2_no_ledger_folder_is_a_ledger_not_started() {
    let (d, pk) = node("ml2");
    std::fs::rename(d.join("ledger"), d.join("away")).unwrap();
    assert_eq!(verify_with(&d, &pk).unwrap(), "OK records=0 checkpoints=0");
    let v = export_built(&d, "ledger", "OK".into(), &pk).unwrap();
    assert_eq!(v["records"].as_array().map(Vec::len), Some(0));
    assert!(plan_sync(&d.join("ledger"), &urls()).unwrap().is_none());
}

#[test]
fn ml3_a_ledger_of_which_only_one_file_is_there_is_not_exported() {
    for gone in ["records.log", "checkpoints.log"] {
        let (d, pk) = node("ml3");
        assert!(
            entropa_platinum::export_decisions_with(&d, &pk).is_ok(),
            "control"
        );
        std::fs::rename(d.join("ledger").join(gone), d.join("away")).unwrap();
        assert!(verify_with(&d, &pk).is_err(), "verify without {gone}");
        let r = entropa_platinum::export_decisions_with(&d, &pk);
        assert!(r.is_err(), "export without {gone}");
    }
}
