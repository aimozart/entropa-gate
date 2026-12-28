//! # entropa-witness
//!
//! The pure core of a checkpoint witness, specified in `docs/ARCHITECTURE-WITNESS.md`: it checks a
//! log's signed checkpoint, checks that it extends the last checkpoint the witness accepted, signs a
//! statement, stores the new state with compare-and-swap, and only then returns the statement. No
//! cloud types and no I/O live here: state comes from a [`StateStore`], time from the caller.

// compiles and runs the README example as a doctest
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;

use entropa_core::anchor::AnyCheckpoint;
use entropa_core::transparency_log::Checkpoint;

pub mod anchor_file;
mod decode;
mod statement;
pub mod strict_json;
mod witness;

pub use decode::{decode_request, decode_statement};
pub use statement::{
    log_id_for, statement_canonical_bytes, statement_canonical_bytes_v2, statement_digest,
    statement_digest_v2, verify_statement,
};
pub use witness::{Witness, DEFAULT_MAX_FUTURE_SECS};

/// A marker no code path returns. Kept so that existing test helpers still compile.
pub const NOT_IMPLEMENTED: &str = "not yet implemented";
/// Largest request body the decoder reads, in bytes (64 KiB).
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// Longest consistency proof accepted, in hashes.
pub const MAX_PROOF_LEN: usize = 64;
/// The statement `type` field.
pub const STATEMENT_TYPE: &str = "witness.cosign";
/// Previous root reported in the statement for the very first checkpoint of a log.
pub const NO_PREVIOUS_ROOT: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Why a request was refused or a statement could not be built. Nothing here is ever signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessError {
    /// Never produced by the crate (kept for test helpers).
    NotImplemented,
    /// Malformed JSON, wrong shape, unknown field, bad hex or number.
    Invalid(String),
    /// A size limit was exceeded.
    Limit(String),
    /// The `log_id` is not configured.
    UnknownLog,
    /// The checkpoint signature does not verify under the configured log key.
    BadSignature,
    /// No stored state for the log and `allow_first` is off.
    FirstNotAllowed,
    /// The checkpoint is smaller than the stored one.
    Rollback,
    /// Same size as the stored checkpoint but a different root (recorded as evidence).
    Equivocation,
    /// The consistency proof does not connect the stored checkpoint to the new one.
    BadConsistency,
    /// Another writer advanced the state first; nothing was signed, retry.
    StoreConflict,
    /// The checkpoint's timestamp is further in the future of the witness clock than allowed.
    TimestampInFuture,
    /// The checkpoint's timestamp is lower than the last one this witness stored for the log.
    TimestampBackwards,
    /// The state store failed.
    Store(String),
    /// The signer failed.
    Sign(String),
    /// The checkpoint version or the ledger is not one this witness accepts for the log.
    LedgerNotAccepted,
}

/// A log the witness is configured to watch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogConfig {
    /// Lowercase hex BLAKE3 of the log's raw public key (see [`log_id_for`]).
    pub log_id: String,
    /// The log's ML-DSA public key, lowercase hex.
    pub pubkey_hex: String,
    /// Accept the very first checkpoint on trust (once, when no state exists).
    pub allow_first: bool,
}

/// The newest checkpoint a witness accepted for one log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct State {
    /// Number of records covered.
    pub size: usize,
    /// Merkle root at `size`.
    pub root: [u8; 32],
}

/// Failure of a state store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// The compare-and-swap lost: the stored version is not the expected one.
    Conflict,
    /// Any other failure.
    Failed(String),
}

/// Where the witness keeps its state. `get` returns the state and an opaque version tag;
/// `compare_and_swap` succeeds only when the stored version still equals `expected`
/// (`None` means "no state yet").
pub trait StateStore {
    /// The stored state for `log_id` and its version tag.
    fn get(&self, log_id: &str) -> Result<Option<(State, String)>, StoreError>;
    /// Replace the state if the version is still `expected`.
    fn compare_and_swap(
        &self,
        log_id: &str,
        expected: Option<&str>,
        new: &State,
    ) -> Result<(), StoreError>;
    /// Append evidence of an equivocation (both checkpoints as received).
    fn record_equivocation(&self, log_id: &str, evidence: &str) -> Result<(), StoreError>;
    /// Whether this store keeps the last checkpoint timestamp with the state (a store that does not is written only when
    /// the state changes, and gets no check that timestamps never go back).
    fn stores_time(&self) -> bool {
        false
    }
    /// The stored state, the last checkpoint timestamp stored with it (`None` when the store keeps none, or the state was
    /// written before timestamps were kept) and its version tag.
    fn get_with_time(
        &self,
        log_id: &str,
    ) -> Result<Option<(State, Option<u64>, String)>, StoreError> {
        Ok(self.get(log_id)?.map(|(s, v)| (s, None, v)))
    }
    /// Replace the state and the last checkpoint timestamp in one step if the version is still `expected`. A store that
    /// keeps no timestamp stores the state only.
    fn compare_and_swap_with_time(
        &self,
        log_id: &str,
        expected: Option<&str>,
        new: &State,
        log_timestamp: u64,
    ) -> Result<(), StoreError> {
        let _ = log_timestamp;
        self.compare_and_swap(log_id, expected, new)
    }
}

impl<T: StateStore + ?Sized> StateStore for std::sync::Arc<T> {
    fn get(&self, log_id: &str) -> Result<Option<(State, String)>, StoreError> {
        (**self).get(log_id)
    }
    fn compare_and_swap(
        &self,
        log_id: &str,
        expected: Option<&str>,
        new: &State,
    ) -> Result<(), StoreError> {
        (**self).compare_and_swap(log_id, expected, new)
    }
    fn record_equivocation(&self, log_id: &str, evidence: &str) -> Result<(), StoreError> {
        (**self).record_equivocation(log_id, evidence)
    }
    fn stores_time(&self) -> bool {
        (**self).stores_time()
    }
    fn get_with_time(
        &self,
        log_id: &str,
    ) -> Result<Option<(State, Option<u64>, String)>, StoreError> {
        (**self).get_with_time(log_id)
    }
    fn compare_and_swap_with_time(
        &self,
        log_id: &str,
        expected: Option<&str>,
        new: &State,
        log_timestamp: u64,
    ) -> Result<(), StoreError> {
        (**self).compare_and_swap_with_time(log_id, expected, new, log_timestamp)
    }
}

/// A decoded cosign request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The log this checkpoint claims to belong to.
    pub log_id: String,
    /// The checkpoint's root, size, time, key and signature (for a v2 or v3 checkpoint, its signature verifies only under its own
    /// version: see `signed`).
    pub checkpoint: Checkpoint,
    /// The checkpoint in its own version, as it was signed: a version 1 request carries a v1 checkpoint, a version 2 request a
    /// v1, v2 or v3 checkpoint (told apart by its key set, as a ledger's checkpoint line is).
    pub signed: AnyCheckpoint,
    /// Consistency proof from the witness's stored checkpoint to this one (empty for the first
    /// checkpoint, for an unchanged size, and when the stored size is 0).
    pub consistency: Vec<[u8; 32]>,
}

impl Request {
    /// Where the witness keeps the state of this checkpoint's log: the log id, and for a v3 checkpoint the log id followed by
    /// `/` and the ledger's own log id, so ledgers that share a signing key keep separate state.
    pub fn state_key(&self) -> String {
        match &self.signed {
            AnyCheckpoint::V3(c) => format!("{}/{}", self.log_id, hex::encode(c.log_id)),
            _ => self.log_id.clone(),
        }
    }
}

/// The ledger a version 2 statement names: the log id and role a v3 checkpoint signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatementLedger {
    /// The ledger's log id, lowercase hex.
    pub ledger_id: String,
    /// The ledger's role.
    pub role: String,
}

/// The signed fields of a witness statement (everything except the signature).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatementFields {
    /// The log id.
    pub log_id: String,
    /// Size of the checkpoint the witness saw.
    pub size: u64,
    /// Its root, lowercase hex.
    pub root: String,
    /// The log's own checkpoint timestamp.
    pub log_timestamp: u64,
    /// The witness's clock when it signed.
    pub witness_time: u64,
    /// Size of the checkpoint it extends (0 for the first).
    pub previous_size: u64,
    /// Root of that checkpoint, lowercase hex ([`NO_PREVIOUS_ROOT`] for the first).
    pub previous_root: String,
    /// The witness public key, lowercase hex.
    pub witness_pubkey: String,
}

/// A decoded witness statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    /// The signed fields.
    pub fields: StatementFields,
    /// ML-DSA signature over [`statement_digest`] of [`statement_canonical_bytes`] (version 1), or over
    /// [`statement_digest_v2`] of [`statement_canonical_bytes_v2`] (version 2), lowercase hex.
    pub sig: String,
    /// The ledger a version 2 statement names (`None` for version 1). A witness answers a v3 checkpoint with version 2.
    pub ledger: Option<StatementLedger>,
}

impl std::fmt::Display for WitnessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WitnessError::NotImplemented => write!(f, "{NOT_IMPLEMENTED}"),
            WitnessError::Invalid(m) => write!(f, "invalid input: {m}"),
            WitnessError::Limit(m) => write!(f, "limit exceeded: {m}"),
            WitnessError::UnknownLog => write!(f, "unknown log"),
            WitnessError::BadSignature => write!(f, "signature does not verify"),
            WitnessError::FirstNotAllowed => {
                write!(f, "no stored state and the first checkpoint is not allowed")
            }
            WitnessError::Rollback => write!(f, "checkpoint is older than the stored one"),
            WitnessError::LedgerNotAccepted => {
                write!(
                    f,
                    "this checkpoint version or ledger is not accepted for the log"
                )
            }
            WitnessError::Equivocation => write!(f, "same size with a different root"),
            WitnessError::BadConsistency => {
                write!(f, "consistency proof does not connect the checkpoints")
            }
            WitnessError::StoreConflict => write!(f, "another writer advanced the state, retry"),
            WitnessError::TimestampInFuture => {
                write!(f, "checkpoint timestamp is too far in the future")
            }
            WitnessError::TimestampBackwards => {
                write!(f, "checkpoint timestamp is before the last one stored")
            }
            WitnessError::Store(m) => write!(f, "state store failed: {m}"),
            WitnessError::Sign(m) => write!(f, "signing failed: {m}"),
        }
    }
}

impl std::error::Error for WitnessError {}
