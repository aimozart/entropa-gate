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
    let (mut wrong, mut judged) = (Vec::new(), 0);
    std::thread::scope(|s| {
        let writer = s.spawn(|| {
            let signer = node_signer(&d).unwrap();
            for _ in 0..150 {
                log_with(&d, &*signer, DEC).unwrap();
            }
        });
        while !writer.is_finished() {
            // a look between a record and its checkpoint is refused; only an export that is made is judged here
            for v in [export_decisions(&d), export_decisions_with(&d, &pk)] {
                let Ok(v) = v else { continue };
                judged += 1;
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
    assert!(judged >= 5, "only {judged} exports were made");
    let n = wrong.len();
    assert!(wrong.is_empty(), "{n} of {judged}: {wrong:#?}");
}
