//! Standalone end-to-end prototype: single writer + Merkle transparency log, wired
//! into a real axum router — entirely separate from the live production router in
//! `lib.rs`/`main.rs`, which still runs the N=3 quorum system serving real customers.
//! See `a stage record (not published)`. Deliberately not merged into `app()`
//! until a migration decision is actually made, per the project rules.
//!
//! **Each customer gets their own private Merkle tree — never intermingled with
//! another customer's usage, in storage or in the tree math itself.** the owner's
//! explicit call, 2026-08-26: "cant intermingle... ea customer get st he perosnal
//! tree." This is also what makes real account deletion possible: deleting one
//! partner's tree can never invalidate another partner's already-issued receipts,
//! since the trees were never shared to begin with (the problem that made deleting
//! from a single shared log structurally impossible).
//!
//! Separate is not secret: the read endpoints (`/api/chain/{partner}`, `/api/receipt/{partner}/{index}`,
//! `/block/{partner}/{index}`) need no key or session, so anyone who knows or guesses a partner's slug can read that
//! partner's records (payload hashes and labels), their submission times and how many there are.

#[cfg(test)]
mod body_tests;
#[cfg(test)]
mod contact_route_tests;
#[cfg(test)]
mod dedupe_tests;
mod export;
#[cfg(test)]
mod export_lock_tests;
mod handlers;
#[cfg(test)]
mod ingest_props;
mod push;
mod rate_tier;
#[cfg(test)]
mod resume_safety_tests;
mod state;
#[cfg(test)]
mod two_writer_tests;
#[cfg(test)]
mod wipe_tests;

pub use handlers::router;
pub use state::ProtoState;
pub(crate) use state::{decode_queued, NotQueued};
#[cfg(test)]
mod tenant_tests;

/// For the fuzz target only (`cargo fuzz` sets this cfg): no other build has it.
#[cfg(fuzzing)]
#[doc(hidden)]
pub fn fuzz_queued(data: &[u8]) {
    let _ = push::decode_push_body_with_id(data);
    let _ = state::decode_queued(data);
}
