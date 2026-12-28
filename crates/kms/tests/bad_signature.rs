//! A key service that answers with a signature which does not verify under the key is refused by the signer. All data
//! is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::{CheckpointSigner, Probe};
use entropa_kms::{KeySpec, KmsClient, KmsError, KmsSigner};

/// Signs another message than the one asked for: the right length, the right key, the wrong signature.
struct WrongAnswer(Probe);
impl KmsClient for WrongAnswer {
    fn public_key_raw(&self) -> Result<Vec<u8>, KmsError> {
        Ok(hex::decode(self.0.pubkey_hex()).unwrap())
    }
    fn sign_raw(&self, _msg: &[u8]) -> Result<Vec<u8>, KmsError> {
        Ok(hex::decode(self.0.sign_hex(b"another message")).unwrap())
    }
}

#[test]
fn bs1_a_signature_that_does_not_verify_is_not_returned() {
    let signer = KmsSigner::new(WrongAnswer(Probe::spawn()), KeySpec::MlDsa65).unwrap();
    assert!(signer.try_sign_hex(b"the message").is_err());
}
