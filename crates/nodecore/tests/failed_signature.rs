//! An append whose event cannot be signed leaves every file of the ledger as it was, also what a stopped writer left there. Synthetic keys
//! and data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::{CheckpointSigner, Probe, SignError};
use entropa_ledger::Kind;
use entropa_nodecore::{append_of, append_v2_of, decision_fields, NodeError, Receipt};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

type Append = fn(&Path, &dyn CheckpointSigner, u64) -> Result<Receipt, NodeError>;
const BOTH: [Append; 2] = [
    |d, s, n| {
        append_of(d, "ledger", s, &fields(s, n), |k| {
            k == Kind::PlatinumDecision
        })
    },
    |d, s, n| {
        append_v2_of(d, "ledger", s, &fields(s, n), |k| {
            k == Kind::PlatinumDecision
        })
    },
];
fn fields(s: &dyn CheckpointSigner, n: u64) -> entropa_ledger::EventFields {
    let r = format!(
        r#"{{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic {n}","output":"o","run_id":"r","provider":"vertex","model_id":"m","input_tokens":1,"output_tokens":1,"cost_micro_usd":1,"ts":{}}}"#,
        1_800_000_000 + n
    );
    decision_fields(&r, &s.pubkey_hex()).unwrap()
}
fn node(tag: &str) -> PathBuf {
    let of_this_call = &Probe::spawn().pubkey_hex()[..16];
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("signed-{tag}-{of_this_call}"));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A signer whose first `good` signatures are made and whose later ones fail.
struct Failing {
    key: Probe,
    asked: AtomicUsize,
    good: usize,
}
impl CheckpointSigner for Failing {
    fn algorithm(&self) -> &'static str {
        "ML-DSA-65"
    }
    fn pubkey_hex(&self) -> String {
        self.key.pubkey_hex()
    }
    fn try_sign_hex(&self, msg: &[u8]) -> Result<String, SignError> {
        if self.asked.fetch_add(1, Ordering::SeqCst) >= self.good {
            return Err(SignError::Backend("no signature".into()));
        }
        Ok(self.key.sign_hex(msg))
    }
}
fn failing_after(good: usize) -> Failing {
    Failing {
        key: Probe::from_signing_key_hex(&"0e".repeat(32)).unwrap(),
        asked: AtomicUsize::new(0),
        good,
    }
}
fn files(d: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut v: Vec<_> = std::fs::read_dir(d.join("ledger"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .map(|p| (p.clone(), std::fs::read(p).unwrap()))
        .collect();
    v.sort();
    v
}

#[test]
fn fs1_a_signature_that_fails_leaves_what_a_stopped_writer_left() {
    for append in BOTH {
        let d = node("fails");
        for n in 0..2 {
            append(&d, &failing_after(2), n).unwrap();
        }
        let checkpoints = d.join("ledger/checkpoints.log");
        let text = std::fs::read_to_string(&checkpoints).unwrap();
        // a whole record without its checkpoint
        let one = text.split_inclusive('\n').next().unwrap();
        std::fs::write(&checkpoints, one).unwrap();
        let before = files(&d);
        assert!(append(&d, &failing_after(0), 2).is_err());
        assert!(files(&d) == before, "a whole record was moved");
        std::fs::write(&checkpoints, &text).unwrap();
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(d.join("ledger/records.log"))
            .unwrap();
        f.write_all(b"7265").unwrap();
        let before = files(&d);
        assert!(append(&d, &failing_after(0), 2).is_err());
        assert!(files(&d) == before, "half a line was moved");
        // and the next append with a good signature goes through
        let r = append(&d, &failing_after(2), 2).unwrap();
        assert_eq!((r.index, r.repairs.len()), (2, 1));
    }
}
