//! Work records: the project's own commits, test runs, merges and releases, recorded on the node as signed, hash-only events.
//! A writer presents a signed capability token; the node checks it offline (issuer, audience, expiry, revocation) and records the event
//! only when the token's actions include `record:<event>`. The event schema has closed codes, ids, hashes and counts, and no free-text
//! field. Approvals (request, approve, deny) are recorded in a second ledger; an approval given on a keyless human's word is accepted
//! only for the classes in [`ATTESTED_CLASSES`]. No network code.
use crate::{GateError, Res};
use entropa_approvals::{ActionClass, Directory, SignedEvent, State};
use entropa_ledger::{Handle, WorkMeta};
use std::path::Path;

/// The event types a work ledger records (closed).
pub const EVENT_TYPES: [&str; 9] = [
    "stage_accepted",
    "pr_opened",
    "pr_merged",
    "site_released",
    "red_commit",
    "green_commit",
    "test_run",
    "sealed_run",
    "finding",
];

/// The classes for which an approval given on a keyless human's word (attested) is recorded. Never deletion, spending or
/// credentials.
pub const ATTESTED_CLASSES: [ActionClass; 3] = [
    ActionClass::Publish,
    ActionClass::Merge,
    ActionClass::Deploy,
];

/// How far ahead of the node's clock an event's time may be, in seconds.
pub const MAX_AHEAD_SECS: u64 = 300;

/// Why a work record or approval was not written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkError {
    /// Refused, with a closed code; nothing was written.
    Refused(&'static str),
    /// The ledger could not be written; the event is kept in the outbox and is appended by [`replay_outbox`].
    Queued,
    /// A file problem outside the ledger.
    Io(String),
}

/// What an append returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkReceipt {
    /// Position in the work ledger.
    pub index: u64,
    /// Ledger size after the append.
    pub size: u64,
    /// Merkle root after the append (hex).
    pub root: String,
}

/// Set the node's trust for work records: the token issuer's public key, the audience tokens must name, and the subjects that may
/// write with the public handle each one writes as.
pub fn configure(
    _dir: &Path,
    _issuer_pubkey_hex: &str,
    _audience: &str,
    _subjects: &[(&str, Handle)],
) -> Res<()> {
    Err(GateError::NotImplemented)
}

/// Store the issuer's signed revocation list (the node refuses every token without a current one).
pub fn set_revocations(_dir: &Path, _list: &[u8]) -> Res<()> {
    Err(GateError::NotImplemented)
}

/// Record one work event (one JSON request) written under `token` at the node time `now`.
pub fn record_work(
    _dir: &Path,
    _token: &[u8],
    _request: &str,
    _now: u64,
) -> Result<WorkReceipt, WorkError> {
    Err(WorkError::Refused("not_implemented"))
}

/// The number of events waiting in the outbox.
pub fn outbox_pending(_dir: &Path) -> usize {
    0
}

/// Append every event waiting in the outbox, in order; returns how many were appended.
pub fn replay_outbox(_dir: &Path, _now: u64) -> Result<usize, WorkError> {
    Err(WorkError::Refused("not_implemented"))
}

/// Re-read the work ledger and check every signature: `OK records=N checkpoints=M root=R`.
pub fn verify_work(_dir: &Path) -> Res<String> {
    Err(GateError::NotImplemented)
}

/// Verify the work ledger and check that its first `size` records still have the Merkle root `root_hex` (the ledger extends the one
/// verified before).
pub fn verify_extends(_dir: &Path, _size: u64, _root_hex: &str) -> Res<String> {
    Err(GateError::NotImplemented)
}

/// The work records, in ledger order, after a full verification.
pub fn read_work(_dir: &Path) -> Res<Vec<(Handle, WorkMeta)>> {
    Err(GateError::NotImplemented)
}

/// Copy what a verifier needs (both ledgers and the public keys) to `out`; never a private key.
pub fn export_work(_dir: &Path, _out: &Path) -> Res<()> {
    Err(GateError::NotImplemented)
}

/// Set the approvals directory (who may request, approve or attest).
pub fn set_directory(_dir: &Path, _directory: &Directory) -> Res<()> {
    Err(GateError::NotImplemented)
}

/// Record one signed approval event (request, approve, deny, consume), checked against the directory and the earlier events first.
pub fn record_approval(_dir: &Path, _signed_event: &str, _now: u64) -> Result<u64, WorkError> {
    Err(WorkError::Refused("not_implemented"))
}

/// Replay the approvals ledger under the current directory.
pub fn approvals_state(_dir: &Path, _now: u64) -> Res<State> {
    Err(GateError::NotImplemented)
}

/// The recorded approval events, in ledger order, after a full verification of the approvals ledger.
pub fn read_approvals(_dir: &Path) -> Res<Vec<SignedEvent>> {
    Err(GateError::NotImplemented)
}
