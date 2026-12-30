//! What a witness signed is compared with the ledger by size AND root: at the same length another history is not "nothing new", and an
//! export does not show a signed statement about other records without a word. The kept statements are evidence and are never touched.
//! Real witness service in-process, test keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::{CheckpointSigner, Probe};
use entropa_platinum::{
    export_built, export_decisions_with, init, log_with, sync_witnesses, verify_with,
};
use entropa_witnessd::{app, FileStateStore, WitnessConfig};
use std::path::{Path, PathBuf};

/// Makes every temporary directory name of this process unique, also for two calls in one clock tick.
static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn tmp(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "ws-{name}-{}-{nanos}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ))
}

const DEC: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"run-N","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;

fn witness(log_pubkey: &str, state: &Path) -> (String, String) {
    let key = Probe::from_signing_key_hex(&"c4".repeat(32)).unwrap();
    let wpk = key.pubkey_hex();
    let router = app(
        WitnessConfig {
            logs: vec![(log_pubkey.to_string(), true)],
        },
        FileStateStore::open(state).unwrap(),
        Box::new(key),
    )
    .unwrap();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            axum::serve(tokio::net::TcpListener::from_std(l).unwrap(), router)
                .await
                .unwrap()
        });
    });
    (format!("http://127.0.0.1:{port}"), wpk)
}

fn log_n(d: &Path, signer: &dyn CheckpointSigner, from: usize, n: usize) {
    for i in from..from + n {
        log_with(d, signer, &DEC.replace("run-N", &format!("run-{i}"))).unwrap();
    }
}

fn key() -> Probe {
    Probe::from_signing_key_hex(&"7e".repeat(32)).unwrap()
}
/// A node with `n` decisions of its own history `from`.
fn node(name: &str, from: usize, n: usize) -> PathBuf {
    let d = tmp(name);
    init(&d).unwrap();
    log_n(&d, &key(), from, n);
    d
}
/// Puts the records and checkpoints of `other` into `d`; what the witness said stays.
fn exchange(d: &Path, other: &Path) {
    for f in ["records.log", "checkpoints.log"] {
        std::fs::copy(other.join("ledger").join(f), d.join("ledger").join(f)).unwrap();
    }
}
fn kept(d: &Path) -> [Vec<u8>; 2] {
    ["witness-state.json", "witness-statements.jsonl"]
        .map(|f| std::fs::read(d.join("ledger").join(f)).unwrap())
}
fn sync(d: &Path, url: &str) -> Result<(), String> {
    let mut r = sync_witnesses(d, "ledger", &[url.to_string()]);
    assert_eq!(r.len(), 1);
    r.remove(0)
}
/// How many contradictions the witness whose state is in `dir` has written down.
fn evidence(dir: &Path) -> usize {
    let mut n = 0;
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            n += evidence(&p);
        } else {
            let text = std::fs::read_to_string(&p).unwrap();
            n += text.matches(r#""witness.evidence""#).count();
        }
    }
    n
}
const SAYS: &str = "signed another root for 3 records than this ledger has";

#[test]
fn wr1_another_history_is_named_by_the_sync_at_the_same_length_and_at_a_greater_one() {
    let memory = tmp("wr1-w");
    let (url, _) = witness(&key().pubkey_hex(), &memory);
    let d = node("wr1", 0, 3);
    sync(&d, &url).unwrap();
    let before = kept(&d);
    assert_eq!(evidence(&memory), 0);
    for (asked, n) in [(1, 3), (2, 5)] {
        exchange(&d, &node("wr1-other", 40, n));
        assert!(
            verify_with(&d, &key().pubkey_hex()).is_ok(),
            "the other history verifies"
        );
        let e = sync(&d, &url).expect_err("another root");
        assert!(e.contains(SAYS), "{n} records: {e}");
        assert_eq!(
            kept(&d),
            before,
            "{n} records: what the witness said was changed"
        );
        // the witness was asked all the same, so that it keeps the signed contradiction too
        assert_eq!(evidence(&memory), asked, "{n} records");
    }
}

#[test]
fn wr2_an_export_with_a_signed_statement_about_other_records_is_refused_by_name() {
    let (url, _) = witness(&key().pubkey_hex(), &tmp("wr2-w"));
    let d = node("wr2", 0, 3);
    let pk = key().pubkey_hex();
    sync(&d, &url).unwrap();
    assert!(export_decisions_with(&d, &pk).is_ok(), "control");
    let before = kept(&d);
    for n in [3, 5] {
        exchange(&d, &node("wr2-other", 40, n));
        let line = verify_with(&d, &pk).unwrap();
        for r in [
            export_decisions_with(&d, &pk),
            export_built(&d, "ledger", line, &pk),
        ] {
            let e = r.expect_err("the statement is about other records");
            assert!(e.contains(SAYS), "{n} records: {e}");
        }
        assert_eq!(kept(&d), before, "{n} records");
    }
}

#[test]
fn wr3_an_honest_ledger_syncs_and_exports_as_before_and_asks_only_when_there_is_something_new() {
    let (url, _) = witness(&key().pubkey_hex(), &tmp("wr3-w"));
    let (d, pk) = (node("wr3", 0, 3), key().pubkey_hex());
    sync(&d, &url).unwrap();
    log_n(&d, &key(), 3, 2);
    sync(&d, &url).unwrap();
    let v = export_decisions_with(&d, &pk).unwrap();
    assert_eq!(v["witnesses"].as_array().unwrap().len(), 2);
    // nothing new: the witness is not asked, so one that is not there does not matter
    let state = d.join("ledger/witness-state.json");
    let nobody = "http://127.0.0.1:9";
    let text = std::fs::read_to_string(&state).unwrap();
    std::fs::write(&state, text.replace(&url, nobody)).unwrap();
    assert_eq!(sync(&d, nobody), Ok(()));
}

/// State kept by an early version has no root, so the size alone cannot say "nothing new": the witness is asked.
#[test]
fn wr4_a_kept_size_without_a_root_is_asked_for_again() {
    let (url, _) = witness(&key().pubkey_hex(), &tmp("wr4-w"));
    let d = node("wr4", 0, 3);
    sync(&d, &url).unwrap();
    let state = d.join("ledger/witness-state.json");
    let mut v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state).unwrap()).unwrap();
    v[&url].as_object_mut().unwrap().remove("root").unwrap();
    std::fs::write(&state, v.to_string()).unwrap();
    assert_eq!(sync(&d, &url), Ok(()), "the same records");
    exchange(&d, &node("wr4-other", 40, 3));
    let e = sync(&d, &url).expect_err("the witness refuses it");
    assert!(e.contains("witness refused (HTTP 409)"), "{e}");
}

/// A line that no witness signed, or one about another log, proves nothing about this ledger: it stops no export, and is counted.
#[test]
fn wr5_a_line_without_a_right_signature_or_about_another_log_stops_no_export() {
    let (url, _) = witness(&key().pubkey_hex(), &tmp("wr5-w"));
    let (d, pk) = (node("wr5", 0, 3), key().pubkey_hex());
    sync(&d, &url).unwrap();
    let file = d.join("ledger/witness-statements.jsonl");
    let right = std::fs::read_to_string(&file).unwrap();
    let st: serde_json::Value = serde_json::from_str(right.trim()).unwrap();
    let unsigned = right.replace(st["root"].as_str().unwrap(), &"ab".repeat(32));
    // a statement of the same witness about a node with another key
    let other = Probe::from_signing_key_hex(&"6e".repeat(32)).unwrap();
    let (other_url, _) = witness(&other.pubkey_hex(), &tmp("wr5-w2"));
    let e = tmp("wr5-e");
    init(&e).unwrap();
    log_n(&e, &other, 40, 3);
    sync(&e, &other_url).unwrap();
    let of_another_log =
        std::fs::read_to_string(e.join("ledger/witness-statements.jsonl")).unwrap();
    std::fs::write(&file, format!("{right}{unsigned}{of_another_log}")).unwrap();
    let v = export_decisions_with(&d, &pk).unwrap();
    assert_eq!(v["witnesses"].as_array().unwrap().len(), 3);
    assert_eq!(v["witnesses_not_for_this_ledger"], 2);
    std::fs::write(&file, right).unwrap();
    let v = export_decisions_with(&d, &pk).unwrap();
    assert_eq!(v["witnesses_not_for_this_ledger"], 0);
}

/// Whoever can write to the folder can add a line signed with a key of their own. It stops the export like any other, but a key this
/// node never kept is not called one of its witnesses.
#[test]
fn wr6_a_statement_under_a_key_the_node_never_kept_is_refused_and_not_called_a_witness() {
    let (url, _) = witness(&key().pubkey_hex(), &tmp("wr6-w"));
    let (d, pk) = (node("wr6", 0, 3), key().pubkey_hex());
    sync(&d, &url).unwrap();
    let file = d.join("ledger/witness-statements.jsonl");
    let right = std::fs::read_to_string(&file).unwrap();
    let st = entropa_witness::verify_statement(
        &right,
        serde_json::from_str::<serde_json::Value>(&right).unwrap()["witness_pubkey"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let stranger = Probe::from_signing_key_hex(&"5d".repeat(32)).unwrap();
    let mut f = st.fields.clone();
    f.root = "ab".repeat(32);
    f.witness_pubkey = stranger.pubkey_hex();
    let sig = stranger.sign_hex(&entropa_witness::statement_digest(
        &entropa_witness::statement_canonical_bytes(&f),
    ));
    let mut line: serde_json::Value =
        serde_json::from_slice(&entropa_witness::statement_canonical_bytes(&f)).unwrap();
    line["sig"] = sig.into();
    std::fs::write(&file, format!("{right}{line}\n")).unwrap();
    let says = "not the key of a witness this node kept";
    let e = export_decisions_with(&d, &pk).expect_err("another root");
    assert!(e.contains(says) && !e.contains("the witness "), "{e}");
    assert!(e.contains(&f.witness_pubkey[..16]), "{e}");
    // of a kept witness it is said as before
    exchange(&d, &node("wr6-other", 40, 3));
    std::fs::write(&file, &right).unwrap();
    let e = export_decisions_with(&d, &pk).expect_err("another root");
    assert!(e.contains(SAYS) && !e.contains(says), "{e}");
    // without the state no key is a kept one
    std::fs::write(d.join("ledger/witness-state.json"), "{}").unwrap();
    let e = export_decisions_with(&d, &pk).expect_err("another root");
    assert!(e.contains(says), "{e}");
}
