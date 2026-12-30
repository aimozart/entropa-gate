//! None of the node program's three writers builds on a last checkpoint the node did not sign. Synthetic data, test keys.
#![cfg_attr(unix, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn lp1_decisions_evidence_and_council_need_the_nodes_own_last_checkpoint() {
    use entropa_core::transparency_log::TransparencyLog;
    use entropa_core::Probe;
    use entropa_platinum::{init, log, log_council, log_evidence};
    use std::path::Path;
    type Log = fn(&Path, &str) -> Result<serde_json::Value, String>;
    let writers: [(&str, Log, &str); 3] = [
        (
            "ledger",
            log,
            r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"r","provider":"vertex","model_id":"m-1","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#,
        ),
        (
            "evidence-ledger",
            log_evidence,
            r#"{"kind":"evidence.control_check","label":"rls_test","decision":"allow","reason":"check_passed","control":"hipaa_164_312_a1","total":25,"passed":25,"flagged":0,"detail":"synthetic","run_id":"r"}"#,
        ),
        (
            "council-ledger",
            log_council,
            r#"{"label":"council_session","actor":"scheduler-agent","decision":"info","reason":"none","subject":"synthetic session","session_id":"council-1"}"#,
        ),
    ];
    for (sub, write, request) in writers {
        let of_this_run = &Probe::spawn().pubkey_hex()[..16];
        let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("lp1-{of_this_run}"));
        init(&d).unwrap();
        entropa_platinum::keys_add(&d, entropa_platinum::Ledger::Council).unwrap();
        for _ in 0..3 {
            write(&d, request).unwrap();
        }
        let (rec, cps) = (
            d.join(sub).join("records.log"),
            d.join(sub).join("checkpoints.log"),
        );
        let records = std::fs::read(&rec).unwrap();
        let own = std::fs::read(&cps).unwrap();
        let mut all = TransparencyLog::new();
        for l in std::str::from_utf8(&records).unwrap().lines() {
            all.append(&hex::decode(l).unwrap());
        }
        let line = serde_json::to_string(&all.checkpoint(&Probe::spawn(), 1_800_000_000)).unwrap();
        std::fs::write(&cps, format!("{line}\n")).unwrap();
        let e = write(&d, request).expect_err(sub);
        assert!(
            e.contains("A last checkpoint this node did not sign"),
            "{sub}: {e}"
        );
        assert_eq!(std::fs::read(&rec).unwrap(), records, "{sub}");
        assert_eq!(
            std::fs::read_to_string(&cps).unwrap(),
            format!("{line}\n"),
            "{sub}"
        );
        // with its own checkpoints back it goes on
        std::fs::write(&cps, own).unwrap();
        assert_eq!(write(&d, request).unwrap()["size"], 4, "{sub}");
    }
}

/// Ledger folder `council-ledger` begun under one key: a key of its own does not go on with it, and `keys-add` says so at once.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn lp2_keys_add_says_that_a_ledger_begun_under_another_key_needs_a_new_folder() {
    let of_this_run = &entropa_core::Probe::spawn().pubkey_hex()[..16];
    let d = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("lp2-{of_this_run}"));
    entropa_platinum::init(&d).unwrap();
    let request = r#"{"kind":"evidence.control_check","label":"rls_test","decision":"allow","reason":"check_passed","control":"hipaa_164_312_a1","total":25,"passed":25,"flagged":0,"detail":"synthetic","run_id":"r"}"#;
    for _ in 0..2 {
        entropa_platinum::log_evidence(&d, request).unwrap();
    }
    // a node of the time before one key for each ledger: its one key signed the evidence
    std::fs::rename(d.join("evidence.key"), d.join("platinum.key")).unwrap();
    entropa_platinum::log_evidence(&d, request).unwrap();
    let add = |name: &str| {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-platinum"))
            .args(["keys-add", d.to_str().unwrap(), name])
            .output()
            .unwrap();
        assert!(o.status.success(), "{name}: {o:?}");
        let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
        (text(&o.stdout), text(&o.stderr))
    };
    // no council ledger yet: nothing to say
    assert_eq!(
        add("council"),
        ("created council.key\n".to_string(), String::new())
    );
    let (out, err) = add("evidence");
    assert_eq!(out, "created evidence.key\n");
    for part in [
        "evidence-ledger",
        "3 records",
        "new directory",
        "docs/KEYS1-MIGRATION.md",
    ] {
        assert!(err.contains(part), "no {part:?} in {err:?}");
    }
    let e = entropa_platinum::log_evidence(&d, request).unwrap_err();
    assert!(e.contains("another key"), "{e}");
    // with the key it was begun under the ledger goes on
    std::fs::rename(d.join("evidence.key"), d.join("evidence.key.away")).unwrap();
    assert_eq!(
        entropa_platinum::log_evidence(&d, request).unwrap()["size"],
        4
    );
}

/// The key asked for is the one the node signs with, never one that merely lies in its folder.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn lp3_another_key_file_in_the_folder_does_not_make_its_checkpoint_the_nodes_own() {
    use entropa_core::transparency_log::TransparencyLog;
    let decision = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"r","provider":"vertex","model_id":"m-1","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;
    let of_this_run = &entropa_core::Probe::spawn().pubkey_hex()[..16];
    let new = |name: &str| {
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{of_this_run}"))
    };
    let (d, stranger) = (new("lp3"), new("lp3-stranger"));
    entropa_platinum::init(&d).unwrap();
    entropa_platinum::init(&stranger).unwrap();
    let hex = std::fs::read_to_string(stranger.join("decisions.key")).unwrap();
    let key = entropa_core::Probe::from_signing_key_hex(hex.trim()).unwrap();
    for _ in 0..3 {
        entropa_platinum::log(&d, decision).unwrap();
    }
    let l = d.join("ledger");
    let mut all = TransparencyLog::new();
    for r in std::fs::read_to_string(l.join("records.log"))
        .unwrap()
        .lines()
    {
        all.append(&hex::decode(r).unwrap());
    }
    let cp = all.checkpoint(&key, 1_800_000_000);
    let line = format!("{}\n", serde_json::to_string(&cp).unwrap());
    std::fs::write(l.join("checkpoints.log"), line).unwrap();
    for name in ["platinum.key", "council.key"] {
        std::fs::copy(stranger.join("decisions.key"), d.join(name)).unwrap();
        let e = entropa_platinum::log(&d, decision).expect_err(name);
        assert!(e.contains("it names another key"), "{name}: {e}");
    }
}

/// The serving node keeps its writer between requests. Files exchanged under it are not what that writer left, so the next request
/// opens the ledger in full, and that opening looks at the last checkpoint.
// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lp4_a_serving_node_whose_files_were_exchanged_refuses_the_next_request() {
    use axum::http::{Request, StatusCode};
    use entropa_core::transparency_log::TransparencyLog;
    use tower::ServiceExt;
    let decision = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"r","provider":"vertex","model_id":"m-1","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;
    for swapped in [false, true] {
        let of_this_run = &entropa_core::Probe::spawn().pubkey_hex()[..16];
        let d =
            std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("lp4-{of_this_run}"));
        entropa_platinum::init(&d).unwrap();
        let signer: entropa_platinum::SharedSigner = std::sync::Arc::new(
            entropa_platinum::load_probe_for(&d, entropa_platinum::Ledger::Decisions)
                .unwrap()
                .0,
        );
        let app = entropa_platinum::serve::router_with(
            d.clone(),
            Ok(signer),
            Err("no key".into()),
            Err("no key".into()),
        );
        let post = || {
            let request = Request::builder()
                .method("POST")
                .uri("/v1/decision")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(decision))
                .unwrap();
            let app = app.clone();
            async move { app.oneshot(request).await.unwrap().status() }
        };
        for _ in 0..4 {
            assert_eq!(post().await, StatusCode::OK);
        }
        let (rec, cps) = (
            d.join("ledger/records.log"),
            d.join("ledger/checkpoints.log"),
        );
        let own = (
            std::fs::read_to_string(&rec).unwrap(),
            std::fs::read_to_string(&cps).unwrap(),
        );
        let mut lines: Vec<&str> = own.0.lines().collect();
        if swapped {
            lines.swap(1, 2);
        }
        let mut all = TransparencyLog::new();
        for l in &lines {
            all.append(&hex::decode(l).unwrap());
        }
        let cp = all.checkpoint(&entropa_core::Probe::spawn(), 1_800_000_000);
        let changed = (
            format!("{}\n", lines.join("\n")),
            format!("{}\n", serde_json::to_string(&cp).unwrap()),
        );
        std::fs::write(&rec, &changed.0).unwrap();
        std::fs::write(&cps, &changed.1).unwrap();
        for _ in 0..2 {
            assert_eq!(
                post().await,
                StatusCode::INTERNAL_SERVER_ERROR,
                "swapped {swapped}"
            );
        }
        assert_eq!(std::fs::read_to_string(&rec).unwrap(), changed.0);
        assert_eq!(std::fs::read_to_string(&cps).unwrap(), changed.1);
        // with its own files back it goes on
        std::fs::write(&rec, &own.0).unwrap();
        std::fs::write(&cps, &own.1).unwrap();
        assert_eq!(post().await, StatusCode::OK);
        let whole = "OK records=5 checkpoints=5";
        assert_eq!(entropa_platinum::verify(&d).unwrap(), whole);
    }
}
