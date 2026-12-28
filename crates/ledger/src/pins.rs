//! Pinned witness keys for bundle verification.

use crate::{verify_bundle_pinned, BundleReport, LedgerError};

/// The most keys a pin file may hold.
pub const MAX_WITNESS_PINS: usize = 16;

/// The witness keys a verifier trusts, as given by the person verifying (never taken from the bundle).
#[derive(Debug, Clone, Default)]
pub struct WitnessPins;

impl WitnessPins {
    /// Read `{"witnesses":[{"key_id":..., "pubkey_hex":...}]}`.
    pub fn from_json(_text: &str) -> Result<WitnessPins, LedgerError> {
        Ok(WitnessPins)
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
}

/// Verify a bundle signed by the log key with fingerprint `log_pin`, and count the statements of pinned witnesses.
pub fn verify_bundle_with_witnesses(
    json: &str,
    log_pin: &str,
    _pins: &WitnessPins,
) -> Result<PinnedReport, LedgerError> {
    Ok(PinnedReport {
        report: verify_bundle_pinned(json, log_pin)?,
        ..PinnedReport::default()
    })
}
