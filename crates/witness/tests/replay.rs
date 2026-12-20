//! An identical replay of a checkpoint the witness already holds costs a signature verify and no new signature: the
//! statement for it is signed once and answered again from memory while the stored state is unchanged. Every check
//! still runs, so a replay the state has moved past is refused. All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_core::{CheckpointSigner, Probe, SignError};
use entropa_witness::{Witness, WitnessError};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// A real signer that counts its signatures.
struct Counting(Probe, Arc<AtomicUsize>);
impl CheckpointSigner for Counting {
    fn algorithm(&self) -> &'static str {
        self.0.algorithm()
    }
    fn pubkey_hex(&self) -> String {
        self.0.pubkey_hex()
    }
    fn try_sign_hex(&self, msg: &[u8]) -> Result<String, SignError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.try_sign_hex(msg)
    }
}

fn counted(log: &SynthLog) -> (Witness<Arc<TestStore>, Counting>, Arc<AtomicUsize>) {
    let n = Arc::new(AtomicUsize::new(0));
    let w = Witness::new(
        vec![config(log, true)],
        TestStore::new(),
        Counting(Probe::spawn(), n.clone()),
    )
    .unwrap();
    (w, n)
}

#[test]
fn rp1_identical_replays_are_signed_once_and_answered_with_the_same_statement() {
    let log = log_with(8);
    let (w, signs) = counted(&log);
    let req = body(&log.log_id(), &log.checkpoint(8, TS), &[]);
    w.cosign(&req, NOW).unwrap();
    assert_eq!(signs.load(Ordering::SeqCst), 1, "the new state is signed");
    let first = w.cosign(&req, NOW + 1).unwrap();
    for i in 2..6 {
        assert_eq!(
            w.cosign(&req, NOW + i).unwrap(),
            first,
            "replay {i} answers the same statement"
        );
    }
    assert_eq!(
        signs.load(Ordering::SeqCst),
        2,
        "the replays are signed once, not once per request"
    );
    let st = cosign_ok(&w, &req, NOW + 9);
    assert_eq!((st.fields.previous_size, st.fields.size), (8, 8));
}

#[test]
fn rp2_a_replay_the_state_has_moved_past_is_still_refused() {
    let log = log_with(12);
    let (w, _) = counted(&log);
    let old = body(&log.log_id(), &log.checkpoint(8, TS), &[]);
    w.cosign(&old, NOW).unwrap();
    w.cosign(&old, NOW + 1).unwrap(); // held in memory now
    let ext = body(
        &log.log_id(),
        &log.checkpoint(12, TS + 1),
        &log.proof(8, 12),
    );
    w.cosign(&ext, NOW + 2).unwrap();
    assert_eq!(cosign_err(&w, &old, NOW + 3), WitnessError::Rollback);
}

#[test]
fn rp3_a_replay_with_a_proof_is_refused_and_a_new_checkpoint_of_the_same_tree_is_signed() {
    let log = log_with(8);
    let (w, signs) = counted(&log);
    let cp = log.checkpoint(8, TS);
    let req = body(&log.log_id(), &cp, &[]);
    w.cosign(&req, NOW).unwrap();
    w.cosign(&req, NOW + 1).unwrap();
    assert_eq!(
        cosign_err(&w, &body(&log.log_id(), &cp, &log.proof(3, 8)), NOW + 2),
        WitnessError::BadConsistency
    );
    let before = signs.load(Ordering::SeqCst);
    let later = cosign_ok(
        &w,
        &body(&log.log_id(), &log.checkpoint(8, TS + 5), &[]),
        NOW + 3,
    );
    assert_eq!(
        later.fields.log_timestamp,
        TS + 5,
        "a new checkpoint is not answered from memory"
    );
    assert_eq!(signs.load(Ordering::SeqCst), before + 1);
}
