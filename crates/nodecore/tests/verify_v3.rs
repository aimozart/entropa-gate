//! Checkpoint v3 at verify: a node ledger whose newest checkpoint is v3 verifies under the node key, and the header `ledger.id`
//! is only a label: to make an edited header match, the v3 lines must be edited too, and then their signature no longer
//! verifies. Fixed test seeds; synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::anchor::{sign_v3, AnyCheckpoint};
use entropa_core::merkle::Hash;
use entropa_core::Probe;
use entropa_ledger::{FileStore, Kind, LedgerStore};
use entropa_nodecore::verify_ledger;
use std::path::PathBuf;

const LOG: Hash = [0x3c; 32];
const OTHER: Hash = [0x4d; 32];

static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn scratch(tag: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "verify-v3-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn probe() -> Probe {
    Probe::from_signing_key_hex(&format!("{:02x}", 4u8).repeat(32)).unwrap()
}
fn accept(k: Kind) -> bool {
    k.is_evidence()
}

/// An evidence ledger of 3 events with v2 checkpoints (append_v2), then one v3 checkpoint over the same records
/// continuing the chain, and its header.
fn v3_ledger(tag: &str) -> (PathBuf, String) {
    let d = scratch(tag);
    let p = probe();
    let pk = p.pubkey_hex();
    for i in 0..3u32 {
        let req = format!(
            r#"{{"kind":"evidence.policy","label":"policy_verdict","decision":"allow","reason":"within_limits","control":"hitrust_01_access_control","total":1,"passed":1,"flagged":0,"detail":"d{i}","run_id":"{i:064x}","ts":{}}}"#,
            1_800_000_000 + i
        );
        let f = entropa_nodecore::evidence_event(&req, &pk).unwrap();
        entropa_nodecore::append_v2(&d, "evidence-ledger", &p, &f).unwrap();
    }
    let l = d.join("evidence-ledger");
    let s = FileStore::open_read_only(&l).unwrap();
    let Some(AnyCheckpoint::V2(last)) = s.any_checkpoints().last().cloned() else {
        panic!("the node did not write a v2 checkpoint")
    };
    let cp = sign_v3(
        &p,
        &LOG,
        "evidence",
        last.counter + 1,
        &last.chain_digest(),
        &last.root,
        last.size,
        last.timestamp + 1,
    )
    .unwrap();
    drop(s);
    let mut text = std::fs::read_to_string(l.join("checkpoints.log")).unwrap();
    text.push_str(&serde_json::to_string(&cp).unwrap());
    text.push('\n');
    std::fs::write(l.join("checkpoints.log"), text).unwrap();
    std::fs::write(
        l.join("ledger.id"),
        format!(
            r#"{{"log_id":"{}","role":"evidence","format":3}}"#,
            hex::encode(LOG)
        ),
    )
    .unwrap();
    (d, pk)
}

#[test]
fn vv1_a_node_ledger_ending_in_a_v3_checkpoint_verifies() {
    let (d, pk) = v3_ledger("vv1");
    let r = verify_ledger(&d, "evidence-ledger", accept, &pk);
    assert!(
        r.as_ref().is_ok_and(|t| t.starts_with("OK records=3 ")),
        "{r:?}"
    );
}

/// Editing the header alone is refused at load (tested in the ledger crate); editing the header and the lines alike breaks the
/// lines' signature.
#[test]
fn vv2_a_header_and_lines_edited_to_another_log_id_fail_on_the_signature() {
    let (d, pk) = v3_ledger("vv2");
    assert!(
        verify_ledger(&d, "evidence-ledger", accept, &pk).is_ok(),
        "the sound v3 ledger does not verify"
    );
    let l = d.join("evidence-ledger");
    let (a, b) = (hex::encode(LOG), hex::encode(OTHER));
    for f in ["ledger.id", "checkpoints.log"] {
        let t = std::fs::read_to_string(l.join(f)).unwrap();
        std::fs::write(l.join(f), t.replace(&a, &b)).unwrap();
    }
    let r = verify_ledger(&d, "evidence-ledger", accept, &pk);
    assert!(
        r.as_ref()
            .is_err_and(|e| format!("{e:?}").contains("signature does not verify")),
        "an edited log id verifies: {r:?}"
    );
}
