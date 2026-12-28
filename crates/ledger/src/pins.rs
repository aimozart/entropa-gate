//! Pinned witness keys for bundle verification.

use crate::bundle::verify_counting;
use crate::{BundleReport, LedgerError};
use entropa_witness::log_id_for;
use serde_json::Value;
use std::collections::BTreeSet;

/// The most keys a pin file may hold.
pub const MAX_WITNESS_PINS: usize = 16;

/// Bounds on a pin file and on one key in it (lower-case hex).
const MAX_PIN_FILE_BYTES: usize = 256 * 1024;
const KEY_HEX_LEN: std::ops::RangeInclusive<usize> = 64..=8192;

/// The witness keys a verifier trusts, as given by the person verifying (never taken from the bundle).
#[derive(Debug, Clone, Default)]
pub struct WitnessPins(BTreeSet<String>);

impl WitnessPins {
    /// Read `{"witnesses":[{"key_id":..., "pubkey_hex":...}]}`. `key_id` is the lower-case hex BLAKE3 of the key bytes (as a
    /// log id is). Refused: any other field, a duplicated JSON key, a wrong `key_id`, the same key twice, no key, or more
    /// than [`MAX_WITNESS_PINS`].
    pub fn from_json(text: &str) -> Result<WitnessPins, LedgerError> {
        let bad = |what: &str| LedgerError::Invalid(format!("witness pins: {what}"));
        if text.len() > MAX_PIN_FILE_BYTES {
            return Err(bad("the file is too large"));
        }
        let v: Value = entropa_witness::strict_json::from_str(text)
            .map_err(|_| bad("not valid JSON or a duplicated key"))?;
        let list = v
            .as_object()
            .filter(|o| o.len() == 1)
            .and_then(|o| o.get("witnesses"))
            .and_then(Value::as_array)
            .ok_or_else(|| bad("expected only a list named witnesses"))?;
        if list.is_empty() || list.len() > MAX_WITNESS_PINS {
            return Err(bad("the number of keys is out of range"));
        }
        let mut keys = BTreeSet::new();
        for e in list {
            let o = e
                .as_object()
                .filter(|o| o.len() == 2)
                .ok_or_else(|| bad("an entry holds key_id and pubkey_hex only"))?;
            let field = |n: &str| o.get(n).and_then(Value::as_str);
            let (Some(id), Some(key)) = (field("key_id"), field("pubkey_hex")) else {
                return Err(bad("an entry holds key_id and pubkey_hex only"));
            };
            let lower_hex = key
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            if !KEY_HEX_LEN.contains(&key.len()) || key.len() % 2 != 0 || !lower_hex {
                return Err(bad("pubkey_hex is not a key"));
            }
            if id != log_id_for(key) {
                return Err(bad("key_id is not the hash of the key"));
            }
            if !keys.insert(key.to_string()) {
                return Err(bad("the same key twice"));
            }
        }
        Ok(WitnessPins(keys))
    }

    pub(crate) fn has(&self, pubkey_hex: &str) -> bool {
        self.0.contains(pubkey_hex)
    }

    /// Fingerprints of the keys not in `signed`, sorted: the order of the pin file has no meaning.
    pub(crate) fn silent(&self, signed: &BTreeSet<&str>) -> Vec<String> {
        let mut out: Vec<String> = self
            .0
            .iter()
            .filter(|k| !signed.contains(k.as_str()))
            .map(|k| log_id_for(k).chars().take(16).collect())
            .collect();
        out.sort();
        out
    }
}

/// What [`verify_bundle_with_witnesses`] found.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PinnedReport {
    /// The counts of [`crate::verify_bundle`].
    pub report: BundleReport,
    /// Pinned key and checkpoint pairs with a verified statement for this log.
    pub witnesses_pinned: usize,
    /// Statements listed in the bundle that are not counted.
    pub witnesses_unknown: usize,
    /// Fingerprints (16 lower-case hex digits) of the pinned keys with no counted statement, sorted.
    pub pinned_without_statement: Vec<String>,
}

/// Verify a bundle signed by the log key with fingerprint `log_pin`, and count the statements of pinned witnesses. A
/// statement that does not verify under the key it names, or names no checkpoint of the bundle, refuses the bundle.
pub fn verify_bundle_with_witnesses(
    json: &str,
    log_pin: &str,
    pins: &WitnessPins,
) -> Result<PinnedReport, LedgerError> {
    crate::bundle::check_pin(log_pin)?;
    let r = verify_counting(json, Some(pins))?;
    crate::bundle::require_log(&r.report, log_pin)?;
    Ok(r)
}
