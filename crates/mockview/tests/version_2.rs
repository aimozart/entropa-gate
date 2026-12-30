//! The mock dashboard shows evidence, which is version 1 only: a ledger with a version 2 record is refused. Synthetic data, test keys.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::anchor::{sign_v2, AnyCheckpoint};
use entropa_core::transparency_log::TransparencyLog;
use entropa_core::Probe;
use entropa_ledger::{FileStore, LedgerStore};
use entropa_mockview::{read_ledger, render};

#[test]
fn a_version_2_record_is_refused() {
    let k = Probe::from_signing_key_hex(&"3e".repeat(32)).unwrap();
    let of_this_run = &Probe::spawn().pubkey_hex()[..16];
    let d =
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("version-2-{of_this_run}"));
    let request = r#"{"kind":"evidence.policy","label":"policy_verdict","decision":"allow","reason":"within_limits","control":"hitrust_01_access_control","total":1,"passed":1,"flagged":0,"detail":"synthetic","run_id":"r","ts":1800000000}"#;
    std::fs::create_dir_all(&d).unwrap();
    let marker = format!("{}\nsynthetic\n", entropa_mockview::LABEL);
    std::fs::write(d.join("MOCK-DATA.txt"), marker).unwrap();
    let event = entropa_nodecore::evidence_event(request, &k.pubkey_hex()).unwrap();
    entropa_nodecore::append_v2(&d, "evidence-ledger", &k, &event).unwrap();
    let shown = || {
        render(
            &read_ledger(&d).unwrap(),
            &k.pubkey_hex(),
            &Default::default(),
        )
    };
    assert!(shown().is_ok(), "control");
    let vectors: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../../ledger/tests/vectors/event_v2.json")).unwrap();
    // the names of nobody: a record any ledger could begin with, signed by this node's key
    let names = vectors[1]["canonical"].as_str().unwrap();
    let names = names.replace("0123456789abcdef", &event.key_id);
    let sig = k.sign_hex(&entropa_ledger::event_digest_v2(names.as_bytes()));
    let text = names.replace(
        ",\"synthetic\"",
        &format!(",\"sig\":\"{sig}\",\"synthetic\""),
    );
    let rec = entropa_core::transparency_log::encode_record(&text, Some("owner.names")).unwrap();
    // put there under a sound checkpoint, whatever it is
    let ledger = d.join("evidence-ledger");
    let add = |file: &str, line: String| {
        let mut text = std::fs::read_to_string(ledger.join(file)).unwrap();
        text.push_str(&format!("{line}\n"));
        std::fs::write(ledger.join(file), text).unwrap();
    };
    let store = FileStore::open_read_only(&ledger).unwrap();
    let mut log = TransparencyLog::new();
    for i in 0..store.len() {
        log.append(&store.record(i).unwrap());
    }
    log.append(&rec);
    let Some(AnyCheckpoint::V2(last)) = store.any_checkpoints().pop() else {
        panic!("a version 2 checkpoint")
    };
    let (root, prev) = (log.checkpoint(&k, 1).root, last.chain_digest());
    let cp = sign_v2(&k, last.counter + 1, &prev, &root, 2, 1_800_000_001).unwrap();
    add(
        "records.log",
        rec.iter().map(|b| format!("{b:02x}")).collect(),
    );
    add("checkpoints.log", serde_json::to_string(&cp).unwrap());
    let store = FileStore::open_read_only(&d.join("evidence-ledger")).unwrap();
    assert_eq!(store.len(), 2);
    let e = format!("{:?}", shown().unwrap_err());
    assert!(
        e.contains("a version 2 record in a ledger that holds none"),
        "{e}"
    );
}
