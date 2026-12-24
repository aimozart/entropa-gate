//! # Entropa API
//!
//! The single-writer Merkle transparency log's backend, split across two real
//! production binaries (`bin/ingest_service.rs`, `bin/transparency_service.rs` —
//! see `ARCHITECTURE.md`). This crate is a library of the modules those binaries
//! (and the customer-facing dashboard/admin panel merged into
//! [`transparency_proto::router`]) are built from — it has no `main.rs` and no
//! top-level `app()` of its own; each binary assembles the router it needs
//! directly from these modules.
//!
//! The public marketing site (landing page, Scryon explorer, `/hire`, `/resume`,
//! `/glossary`) is a separate, statically-hosted service that reads chain data
//! purely as an HTTP client of the transparency service — this crate carries no
//! marketing HTML.

mod admin;
mod clock;
/// The admin panel's router and its login limits.
pub use admin::limit::{
    admin_secret_at_start, LoginLimiter, ADMIN_FAIL_WINDOW_SECS, ADMIN_MAX_FAILS,
    ADMIN_MAX_TRACKED, MIN_ADMIN_SECRET_CHARS,
};
pub use admin::router as admin_router;
pub mod contact;
pub mod dashboard;
#[cfg(test)]
mod fake_firestore;
pub mod gmail;
pub mod heartbeat;
mod html;
pub mod ingest;
pub mod partner_directory;
pub mod persistence;
pub mod probe_key;
pub mod pubsub;
pub mod pull_subscriber;
mod refusal;
pub mod secret;
pub mod sequencer;
pub mod transparency_persistence;
pub mod transparency_proto;
