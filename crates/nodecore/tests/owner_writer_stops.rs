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
use entropa_nodecore::{append, append_decision, decision_fields, verify_ledger, LedgerV2};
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

const QUICK: &str = "ENTROPA_QUICK_CHILD_DIR";
fn decide(d: &Path) -> Result<(u64, usize), String> {
    append_decision(d, "l", &key(), REQUEST, decisions)
        .map(|r| (r.index, r.set_aside.len()))
        .map_err(|e| e.to_string())
}

/// The child: does nothing in a normal run.
#[test]
fn child_writes_two_decisions() {
    if let Some(d) = std::env::var_os(QUICK) {
        for _ in 0..2 {
            println!("SAID {:?}", decide(Path::new(&d)));
        }
    }
}

#[test]
fn s3_a_quick_writer_stopped_at_any_step_loses_nothing_it_has_answered() {
    // the names are there; the first decision reads the ledger, the second comes from the quick writer
    for (point, dies, left) in [
        ("torn-record", true, 0),
        ("after-record", true, 1),
        ("torn-checkpoint", true, 1),
        ("after-checkpoint", true, 0),
        ("short-record", false, 0),
        ("short-checkpoint", false, 1),
    ] {
        let d = Scratch::new(&format!("nodecore-quick-{point}-{}", std::process::id()));
        assert_eq!(set_names(&d), Ok(0));
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "child_writes_two_decisions", "--nocapture"])
            .env(QUICK, &*d)
            .env("ENTROPA_FAULT", format!("{point}@2"))
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout).to_string();
        assert_eq!(out.status.success(), !dies, "{point}: {said}");
        assert!(said.contains("SAID Ok((1, 0))"), "{point}: {said}");
        assert!(!said.contains("SAID Ok((2, 0))"), "{point}: {said}");
        assert_eq!(said.contains("SAID Err"), !dies, "{point}: {said}");
        // killed after its last write, the second decision is there, and the caller may send it again
        let index = if point == "after-checkpoint" { 3 } else { 2 };
        assert_eq!(decide(&d), Ok((index, left)), "{point}");
        assert_eq!(decide(&d), Ok((index + 1, 0)), "{point}");
        let n = index + 2;
        let line = verify_ledger(&d, "l", decisions, &key().pubkey_hex()).unwrap();
        assert_eq!(line, format!("OK records={n} checkpoints={n}"), "{point}");
    }
}

#[test]
fn s4_a_signature_that_fails_or_waits_on_demand() {
    let run = |tag: &str, child: &str, var: &str, fault: &str| {
        let d = Scratch::new(&format!("nodecore-sign-{tag}-{}", std::process::id()));
        if child == "child_writes_two_decisions" {
            set_names(&d).unwrap();
        }
        let start = std::time::Instant::now();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", child, "--nocapture"])
            .env(var, &*d)
            .env("ENTROPA_FAULT", fault)
            .env("ENTROPA_FAULT_WAIT_MS", "700")
            .output()
            .unwrap();
        assert!(out.status.success());
        let said = String::from_utf8_lossy(&out.stdout).to_string();
        (d, said, start.elapsed().as_millis())
    };
    for n in [1, 2] {
        let fault = format!("sign-fails@{n}");
        let (d, said, _) = run(&fault, "child_sets_the_names", CHILD, &fault);
        assert!(said.contains("ERR") && said.contains("no answer"), "{said}");
        assert!(!d.join("l/ledger.id").exists() && !d.join("l/.lock").is_dir());
        let (_, said, _) = run(&fault, "child_writes_two_decisions", QUICK, &fault);
        // the first decision fails and the second takes its place
        assert!(
            said.contains("SAID Err") && said.contains("SAID Ok((1, 0))"),
            "{said}"
        );
        let fault = format!("sign-waits@{n}");
        let (_, said, ms) = run(&fault, "child_sets_the_names", CHILD, &fault);
        assert!(said.contains("ACK 0") && ms >= 700, "{ms} ms: {said}");
    }
}

#[test]
fn s5_a_quick_writer_killed_while_it_puts_the_lock_folder_back_loses_nothing() {
    for point in ["lock-room", "lock-changed"] {
        let d = Scratch::new(&format!("nodecore-lock-{point}-{}", std::process::id()));
        assert_eq!(set_names(&d), Ok(0));
        let lock = d.join("l/.lock");
        std::fs::rename(&lock, d.join("away")).unwrap();
        std::fs::write(&lock, "").unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "child_writes_two_decisions", "--nocapture"])
            .env(QUICK, &*d)
            .env("ENTROPA_FAULT", format!("{point}@1"))
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout).to_string();
        assert!(!out.status.success(), "{point}: {said}");
        assert!(!said.contains("SAID"), "{point}: {said}");
        assert_eq!(decide(&d), Ok((1, 0)), "{point}");
        assert!(lock.is_dir(), "{point}");
        assert_eq!(decide(&d), Ok((2, 0)), "{point}");
        let line = verify_ledger(&d, "l", decisions, &key().pubkey_hex()).unwrap();
        assert_eq!(line, "OK records=3 checkpoints=3", "{point}");
    }
}
