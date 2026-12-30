//! An export made while a writer appends holds exactly the records its own verdict counts. Test keys only; no network.
#![cfg_attr(unix, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn oe1_an_export_beside_a_writer_holds_the_records_its_verdict_counts() {
    use entropa_platinum::{export_decisions, export_decisions_with, init, log_with, node_signer};
    const DEC: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"run-oe","provider":"vertex","model_id":"m-1","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;
    let d = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "oe1-{}-{}",
        std::process::id(),
        entropa_core::Probe::spawn().pubkey_hex()[..16].to_owned()
    ));
    init(&d).unwrap();
    let pk = node_signer(&d).unwrap().pubkey_hex();
    log_with(&d, &*node_signer(&d).unwrap(), DEC).unwrap();
    let mut wrong = Vec::new();
    // the writer goes on until 5 exports were judged beside it, however slow the machine is
    let judged = std::sync::atomic::AtomicU32::new(0);
    let count = || judged.load(std::sync::atomic::Ordering::SeqCst);
    std::thread::scope(|s| {
        let writer = s.spawn(|| {
            let signer = node_signer(&d).unwrap();
            let (mut written, start) = (0, std::time::Instant::now());
            while written < 150 || (count() < 5 && start.elapsed().as_secs() < 60) {
                log_with(&d, &*signer, DEC).unwrap();
                written += 1;
            }
        });
        while !writer.is_finished() {
            // a look between a record and its checkpoint is refused; only an export that is made is judged here
            for v in [export_decisions(&d), export_decisions_with(&d, &pk)] {
                let Ok(v) = v else { continue };
                judged.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let n = |k: &str| v[k].as_array().unwrap().len();
                let holds = format!(
                    "OK records={} checkpoints={}",
                    n("records"),
                    n("checkpoints")
                );
                if v["verified"] != holds.as_str() {
                    wrong.push(format!("says {}, holds {holds}", v["verified"]));
                }
            }
        }
    });
    let judged = count();
    assert!(judged >= 5, "only {judged} exports were made in 60 seconds");
    let n = wrong.len();
    assert!(wrong.is_empty(), "{n} of {judged}: {wrong:#?}");
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn oe2_an_export_waits_for_a_checkpoint_that_is_on_its_way() {
    use entropa_platinum::{export_decisions, init, log_with, node_signer, verify};
    use std::io::Write;
    const DEC: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"run-oe","provider":"vertex","model_id":"m-1","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;
    let d = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "oe2-{}-{}",
        std::process::id(),
        entropa_core::Probe::spawn().pubkey_hex()[..16].to_owned()
    ));
    init(&d).unwrap();
    for _ in 0..3 {
        log_with(&d, &*node_signer(&d).unwrap(), DEC).unwrap();
    }
    let p = d.join("ledger/checkpoints.log");
    let whole = std::fs::read_to_string(&p).unwrap();
    let before_last = whole.trim_end().rfind('\n').unwrap() + 1;
    let beside = |look: &dyn Fn()| {
        std::fs::write(&p, &whole[..before_last]).unwrap();
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(20));
                let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
                f.write_all(&whole.as_bytes()[before_last..]).unwrap();
            });
            look();
        });
    };
    beside(&|| assert_eq!(verify(&d).unwrap(), "OK records=3 checkpoints=3"));
    beside(&|| {
        let v = export_decisions(&d).unwrap();
        assert_eq!(v["verified"], "OK records=3 checkpoints=3");
        assert_eq!(v["records"].as_array().unwrap().len(), 3);
    });
    // left like that, it is refused
    std::fs::write(&p, &whole[..before_last]).unwrap();
    let e = export_decisions(&d).unwrap_err();
    assert!(e.contains("does not cover every record"), "{e}");
}
