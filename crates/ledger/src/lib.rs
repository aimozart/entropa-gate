//! # entropa-ledger
//!
//! The core the public explorer depends on (`docs/ARCHITECTURE-EXPLORER.md`): a closed-code,
//! data-minimal event schema; an append-only ledger store with a local-file implementation; a
//! deterministic synthetic scenario generator that drives the real Cedar, approvals and witness
//! crates with per-actor keys; and the export of a static JSON bundle that the front end and the
//! WebAssembly verifier consume, together with a standalone bundle verifier.

mod bundle;
mod council;
pub mod durable;
mod event;
mod event_v2;
mod evidence;
// the crash-test fault points must never reach a shipped build: a release build (no debug assertions) refuses to compile with them
#[cfg(all(feature = "faults", not(debug_assertions)))]
compile_error!(
    "the faults feature is for crash tests only and cannot be built without debug assertions"
);
#[cfg(all(feature = "sync-seam", not(debug_assertions)))]
compile_error!(
    "the sync-seam feature is for tests only and cannot be built without debug assertions"
);
/// Test-only fault points (the `faults` feature).
#[cfg(feature = "faults")]
pub mod faults;
#[cfg(feature = "engine")]
mod generator;
pub mod header;
mod keys;
mod pins;
mod plain;
mod platinum;
mod raw;
#[cfg(feature = "engine")]
mod scenarios;
mod store;
mod switch;
mod vocab;
mod work;

pub use bundle::{verify_bundle, verify_bundle_pinned, BundleReport};
pub use council::{council_fields, CouncilStep};
pub use event::{
    decode_event, encode_event, event_canonical_bytes, event_digest, sign_event, verify_event,
    work_shape, AgentMeta, Event, EventFields, EvidenceMeta, WorkMeta,
};
pub use event_v2::{
    decode_any, decode_event_v2, event_digest_v2, is_description, is_own_word, is_owner_name,
    is_version_2, verify_any, AnyEvent, BodyV2, DecisionV2, EventV2, LedgerKind, ModelV2, OwnText,
    OwnerNames, OwnerRules, OwnerWord, Whose, WordList, WorkV2, ACTORS_V2, EVENT_TYPE_V2,
    LABELS_V2, MAX_NAMES, MAX_OWN_WORDS, MAX_WORD_DEFINITIONS, OTHER_KEY_ID, OWNER_NAMES,
    OWNER_WORD, PROVIDERS_V2, REASONS_V2, REFUSED_NAMES,
};
pub use evidence::{evidence_fields, EvidenceRecord};
#[cfg(feature = "engine")]
pub use generator::{Generator, RunSummary};
pub use keys::Keys;
pub use pins::{verify_bundle_with_witnesses, PinnedReport, WitnessPins, MAX_WITNESS_PINS};
pub use plain::{marked, plain_english, plain_v2};
pub use platinum::{platinum_fields, platinum_subject, PlatinumDecision};
pub use raw::{
    check_checkpoint_line, read_raw, read_raw_live, read_raw_with, RawLedger, MAX_CHECKPOINT_LINE,
    MAX_RECORD_LINE,
};
pub use store::{
    fingerprint, header_is_lost, set_lines_aside, too_many_uncovered, FileStore, Fingerprint,
    Found, LedgerStore, MemoryStore, ReadBefore, WarmWriter, HELD_ELSEWHERE, HOLDS_VERSION_2,
};
pub use vocab::{
    ControlCode, Decision, Handle, Kind, LabelCode, Provider, ReasonCode, RoleCode, Severity,
    Tenant, WorkCode,
};
pub use work::work_fields;

/// The marker the S7b stubs answered with. Kept so the S7b test helpers still compile; the
/// finished crate never produces it.
pub const NOT_IMPLEMENTED: &str = "not yet implemented";
/// Largest event payload accepted by the decoder, in bytes.
pub const MAX_EVENT_BYTES: usize = 16 * 1024;
/// Largest bundle the exporter may produce, in bytes (5 MiB).
pub const MAX_BUNDLE_BYTES: usize = 5 * 1024 * 1024;
/// The `type` field of every event this crate writes.
pub const EVENT_TYPE: &str = "explorer.event";

/// Errors from this crate. No message ever echoes an offending input value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    /// Never produced by the finished crate (kept for the S7b test helpers).
    NotImplemented,
    /// Malformed or out-of-vocabulary input.
    Invalid(String),
    /// A size limit was exceeded.
    Limit(String),
    /// The store's files cannot be used (I/O failure, store already open).
    Io(String),
    /// The store's content is inconsistent with its checkpoints or truncated.
    Corrupt(String),
    /// Signing failed.
    Sign(String),
    /// A signature, receipt, proof or statement did not verify.
    Verify(String),
}
