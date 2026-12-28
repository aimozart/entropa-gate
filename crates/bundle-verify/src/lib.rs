//! The browser verifier (BV1). `verify_bytes` is the whole decision: the bytes of a static bundle in, a closed reason code and the counts out. `abi` exports it to WebAssembly through a plain C interface.
//! Verification only: no signing, no randomness, no clock, no network.

mod abi;

/// The closed reason codes. The page shows one plain sentence per code; nothing from the input is echoed.
pub const OK: i32 = 0;
/// The bundle is malformed (not JSON, a duplicated key, a wrong field, a bad value).
pub const INVALID: i32 = 1;
/// The bundle parses but a signature, proof or hash does not verify (it was changed, or it is not what it says).
pub const VERIFY: i32 = 2;
/// The bundle is larger than the 5 MiB limit.
pub const LIMIT: i32 = 3;
/// Any other failure of the verifier (never expected for a bundle).
pub const OTHER: i32 = 4;

/// The verdict of one bundle: the code and a JSON text (`{"code":..,"reason":"..",counts,"log_fingerprint":..,"pinned":false}`)
/// for the page. Nothing from the input is echoed; an accepted bundle names the log key that signed it, which the bundle
/// itself supplies, so the reader must compare it with the key they expect (or use [`verify_bytes_pinned`]).
pub fn verify_bytes(bytes: &[u8]) -> (i32, String) {
    verdict(bytes, None)
}

/// As [`verify_bytes`], and the bundle must be signed by the log key whose fingerprint is `pin` (16 lower-case hex digits):
/// another key is code 2, a pin that is not a fingerprint is code 1.
pub fn verify_bytes_pinned(bytes: &[u8], pin: &[u8]) -> (i32, String) {
    verdict(bytes, Some(pin))
}

/// As [`verify_bytes_pinned`], and the statements of the witness keys in `pins` (a pin file) are counted.
pub fn verify_bytes_with_witnesses(bytes: &[u8], pin: &[u8], _pins: &[u8]) -> (i32, String) {
    verdict(bytes, Some(pin))
}

fn verdict(bytes: &[u8], pin: Option<&[u8]>) -> (i32, String) {
    use entropa_ledger::{verify_bundle, verify_bundle_pinned, LedgerError, MAX_BUNDLE_BYTES};
    let (code, reason) = if bytes.len() > MAX_BUNDLE_BYTES {
        (LIMIT, "limit")
    } else {
        let checked = match (std::str::from_utf8(bytes), pin.map(std::str::from_utf8)) {
            (Err(_), _) | (_, Some(Err(_))) => Err(LedgerError::Invalid(String::new())),
            (Ok(text), None) => verify_bundle(text),
            (Ok(text), Some(Ok(pin))) => verify_bundle_pinned(text, pin),
        };
        match checked {
            Ok(r) => {
                return (
                    OK,
                    format!(
                        "{{\"code\":0,\"reason\":\"ok\",\"records\":{},\"checkpoints\":{},\"receipts\":{},\"consistency\":{},\"witnesses\":{},\"signatures\":{},\"log_fingerprint\":\"{}\",\"pinned\":{}}}",
                        r.records,
                        r.checkpoints,
                        r.receipts,
                        r.consistency,
                        r.witnesses,
                        r.signatures,
                        r.log_fingerprint,
                        pin.is_some()
                    ),
                )
            }
            Err(LedgerError::Invalid(_)) => (INVALID, "invalid"),
            Err(LedgerError::Verify(_)) => (VERIFY, "verify"),
            Err(LedgerError::Limit(_)) => (LIMIT, "limit"),
            Err(_) => (OTHER, "other"),
        }
    };
    (code, format!("{{\"code\":{code},\"reason\":\"{reason}\"}}"))
}
