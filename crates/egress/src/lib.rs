//! Egress Guard engine (EG1): a deterministic, offline check of every outbound model or tool request. It holds no network client, reads no
//! clock to decide, and contains no learned component. Design: `a stage record (not published)`; plan and bars: `a stage record (not published)`. Results are "tested
//! against these sets": nothing here claims that all secrets or all personal data are found.
#![deny(missing_docs)]

/// Compiles the example in the README.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExample;

pub mod allow;
pub mod contain;
pub mod context;
pub mod decide;
pub mod detect;
#[doc(hidden)]
pub mod eval;
pub mod policy;
pub mod record;
#[doc(hidden)]
pub mod sealed;
pub mod send;
mod strict_json;
pub mod v2;
pub mod views;
#[doc(hidden)]
pub mod wired;
