//! One wrong signature from a key service writes nothing: an event and its checkpoint are signed separately, so a good
//! checkpoint must not carry a record whose own signature does not verify into the ledger. All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::{CheckpointSigner, Probe};
use entropa_kms::{KeySpec, KmsClient, KmsError, KmsSigner};
use entropa_platinum::{init, log_with};
use std::cell::Cell;
use std::path::{Path, PathBuf};

const DEC: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"run-kms","provider":"vertex","model_id":"m-1","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;

/// Wrong on the first call only; every later signature (the checkpoint's) is good.
struct FirstAnswerWrong {
    key: Probe,
    calls: Cell<usize>,
}
impl KmsClient for FirstAnswerWrong {
    fn public_key_raw(&self) -> Result<Vec<u8>, KmsError> {
        Ok(hex::decode(self.key.pubkey_hex()).unwrap())
    }
    fn sign_raw(&self, msg: &[u8]) -> Result<Vec<u8>, KmsError> {
        let call = self.calls.replace(self.calls.get() + 1);
        let signed: &[u8] = if call == 0 { b"another message" } else { msg };
        Ok(hex::decode(self.key.sign_hex(signed)).unwrap())
    }
}

/// The bytes of every records.log below `dir`.
fn records(dir: &Path) -> u64 {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| {
            let p = e.path();
            if p.is_dir() {
                records(&p)
            } else if p.ends_with("records.log") {
                std::fs::metadata(&p).unwrap().len()
            } else {
                0
            }
        })
        .sum()
}

#[test]
fn bs2_one_wrong_signature_leaves_the_ledger_as_it_was() {
    let dir =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("kms-bad-{}", std::process::id()));
    init(&dir).unwrap();
    let client = FirstAnswerWrong {
        key: Probe::spawn(),
        calls: Cell::new(0),
    };
    let signer = KmsSigner::new(client, KeySpec::MlDsa65).unwrap();
    assert_eq!(records(&dir), 0, "setup");
    assert!(log_with(&dir, &signer as &dyn CheckpointSigner, DEC).is_err());
    assert_eq!(records(&dir), 0, "a record was written");
}
