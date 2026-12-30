//! The switch to version 2 records, killed at each of its steps or on a disk that fills up (built only with the `faults` test feature,
//! Unix only). The test binary runs itself again as a child that sets the names; afterwards the same step finishes the switch.
//! Synthetic data only.
#![cfg(all(unix, feature = "faults"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod scratch;
#[path = "../../ledger/tests/common/v2.rs"]
mod v2;
use entropa_core::Probe;
use entropa_ledger::{BodyV2, Kind, LedgerKind, OwnerNames};
use entropa_nodecore::{append, decision_fields, verify_ledger, LedgerV2};
use scratch::Scratch;
use std::path::Path;

const CHILD: &str = "ENTROPA_SWITCH_CHILD_DIR";
const REQUEST: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"r","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;

fn key() -> Probe {
    Probe::from_signing_key_hex(&"2f".repeat(32)).unwrap()
}
fn decisions(k: Kind) -> bool {
    k == Kind::PlatinumDecision
}
fn set_names(d: &Path) -> Result<u64, String> {
    let k = key();
    let mut l = LedgerV2::open_to_switch(&d.join("l"), decisions, &k.pubkey_hex())
        .map_err(|e| format!("{e:?}"))?;
    let names = OwnerNames {
        ledger: LedgerKind::Decisions,
        tenant: Some("acme".into()),
        handle: None,
        synthetic: true,
        tenant_text: None,
        handle_text: None,
    };
    l.append(&k, v2::TS, BodyV2::Names(names))
        .map(|r| r.index)
        .map_err(|e| e.to_string())
}

/// The child: does nothing in a normal run.
#[test]
fn child_sets_the_names() {
    if let Some(d) = std::env::var_os(CHILD) {
        match set_names(Path::new(&d)) {
            Ok(i) => println!("ACK {i}"),
            Err(e) => println!("ERR {e}"),
        }
    }
}

#[test]
fn s1_a_switch_killed_at_any_step_is_finished_by_the_same_step() {
    for (point, dies, verifies) in [
        ("switch-header", true, true),
        ("switch-lock", true, true),
        ("torn-record", true, false),
        ("after-record", true, false),
        ("torn-checkpoint", true, false),
        ("after-checkpoint", true, true),
        ("short-record", false, false),
        ("short-checkpoint", false, false),
    ] {
        let d = Scratch::new(&format!("nodecore-switch-{point}-{}", std::process::id()));
        v2::put(&d.join("l"), &key(), &[v2::old_decision(&key(), 1)]);
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "child_sets_the_names", "--nocapture"])
            .env(CHILD, &*d)
            .env("ENTROPA_FAULT", format!("{point}@1"))
            .output()
            .unwrap();
        // what the child said, without the lines of its test runner
        let said = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| l.contains("ACK") || l.contains("ERR"))
            .collect::<String>();
        assert_eq!(out.status.success(), !dies, "{point}: {said}");
        assert!(!said.contains("ACK"), "{point}: {said}");
        assert_eq!(said.contains("ERR"), !dies, "{point}: {said}");
        let line = verify_ledger(&d, "l", decisions, &key().pubkey_hex());
        assert_eq!(line.is_ok(), verifies, "{point}: {line:?}");
        // whatever stands there, no version 1 record gets in
        let old = decision_fields(REQUEST, &key().pubkey_hex()).unwrap();
        assert!(append(&d, "l", &key(), &old).is_err(), "{point}");
        // killed after its last write, the names are there; the same step again sets them once more
        let index = if point == "after-checkpoint" { 2 } else { 1 };
        assert_eq!(set_names(&d), Ok(index), "{point}");
        let line = verify_ledger(&d, "l", decisions, &key().pubkey_hex()).unwrap();
        let n = index + 1;
        assert_eq!(line, format!("OK records={n} checkpoints={n}"), "{point}");
        assert!(d.join("l/.lock").is_dir(), "{point}");
        assert!(!d.join("l/.lock.swap").exists(), "{point}");
    }
}
