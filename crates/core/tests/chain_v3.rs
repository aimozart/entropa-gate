//! The chain of the v2 and v3 checkpoints of one ledger, judged by the verifier: every v3 checkpoint names the same ledger by log id
//! AND by role, the counters go on from v2 to v3, and an older format never follows a newer one. Each checkpoint here is
//! correctly signed and covers the right records, so only the chain can be wrong. Test keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::anchor::*;
use entropa_core::merkle::{leaf_hash, root, Hash};
use entropa_core::transparency_log::TransparencyLog;
use entropa_core::Probe;

const LOG_A: Hash = [0xa1; 32];
const LOG_B: Hash = [0xb2; 32];

fn key() -> Probe {
    Probe::from_signing_key_hex(&hex::encode([3u8; 32])).unwrap()
}
/// What the next checkpoint is: its format, for v3 the ledger it names, and the counter it carries when that is not the next.
#[derive(Clone, Copy)]
enum Next {
    V1,
    V2,
    V3(Hash, &'static str),
    /// A v3 checkpoint that begins a new chain: counter 1 and no link.
    V3Anew(Hash, &'static str),
}
use Next::{V3Anew, V1, V2, V3};

/// A ledger of one record per checkpoint, each checkpoint as `list` says, and the verifier's word on it.
fn verdict(list: &[Next]) -> Verdict {
    let k = key();
    let (mut log, mut leaves, mut cps) = (TransparencyLog::new(), Vec::new(), Vec::new());
    let (mut counter, mut prev) = (0u64, [0u8; 32]);
    for (i, n) in list.iter().enumerate() {
        let rec = format!("record {i}");
        log.append(rec.as_bytes());
        leaves.push(leaf_hash(rec.as_bytes()));
        let (r, size, ts) = (
            root(&leaves).unwrap(),
            leaves.len(),
            1_800_000_000 + i as u64,
        );
        let v3 = |id: &Hash, role: &str, counter, prev: Hash| {
            AnyCheckpoint::V3(sign_v3(&k, id, role, counter, &prev, &r, size, ts).unwrap())
        };
        let cp = match n {
            V1 => AnyCheckpoint::V1(log.checkpoint(&k, ts)),
            V2 => AnyCheckpoint::V2(sign_v2(&k, counter + 1, &prev, &r, size, ts).unwrap()),
            V3(id, role) => v3(id, role, counter + 1, prev),
            V3Anew(id, role) => v3(id, role, 1, [0; 32]),
        };
        match &cp {
            AnyCheckpoint::V1(_) => {}
            AnyCheckpoint::V2(c) => (counter, prev) = (c.counter, c.chain_digest()),
            AnyCheckpoint::V3(c) => (counter, prev) = (c.counter, c.chain_digest()),
        }
        cps.push(cp);
    }
    assess(&leaves, &cps, &[], &k.pubkey_hex(), false)
}

#[test]
fn ch1_one_ledger_through_the_formats_is_accepted() {
    let d = V3(LOG_A, "decisions");
    for (what, list) in [
        ("v3 only", vec![d, d, d]),
        ("v1, v2, v3", vec![V1, V1, V2, V2, d, d]),
        ("v2, v3", vec![V2, d, d]),
        ("v1, v3", vec![V1, d]),
    ] {
        assert_eq!(verdict(&list), Verdict::OkUnanchored, "{what}");
    }
}

#[test]
fn ch2_a_v3_checkpoint_that_names_another_ledger_is_refused_by_the_log_id_alone_and_by_the_role_alone(
) {
    let d = V3(LOG_A, "decisions");
    for (what, other) in [
        ("another log id, the same role", V3(LOG_B, "decisions")),
        ("the same log id, another role", V3(LOG_A, "work")),
        ("both others", V3(LOG_B, "work")),
    ] {
        for list in [vec![d, other], vec![V2, d, d, other], vec![other, d]] {
            assert_eq!(verdict(&list), Verdict::CheckpointMismatch, "{what}");
        }
    }
}

#[test]
fn ch3_an_older_format_after_a_newer_one_and_a_chain_begun_anew_are_refused() {
    let d = V3(LOG_A, "decisions");
    let anew = V3Anew(LOG_A, "decisions");
    for (what, list) in [
        ("v2 after v3", vec![d, V2]),
        ("v2 after v2 and v3", vec![V2, d, V2]),
        ("v1 after v3", vec![d, V1]),
        ("v1 after v2", vec![V2, V1]),
        ("a new chain after v2", vec![V2, anew]),
        ("a new chain after v3", vec![d, anew]),
    ] {
        assert_eq!(verdict(&list), Verdict::CheckpointMismatch, "{what}");
    }
    // a first v3 checkpoint begins its chain, also after v1
    assert_eq!(verdict(&[V1, anew]), Verdict::OkUnanchored);
}
