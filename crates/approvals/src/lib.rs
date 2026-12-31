//! # entropa-approvals
//!
//! Signed approval records and a human gate over the Entropa log, specified in
//! `docs/ARCHITECTURE-APPROVALS.md`: data-minimal events (request, approve, deny, consume) signed
//! with ML-DSA-65, an actor directory, a deterministic replay with the validity rules, and a pure
//! gate. The ledger records approvals; it is never the authority for hard-rule actions until
//! an approver key is held by the operator.

// compiles and runs the README example as a doctest (it signs, so only with `signing`)
#[cfg(all(doctest, feature = "signing"))]
#[doc = include_str!("../README.md")]
struct Readme;

use std::collections::BTreeMap;

mod codec;
mod directory;
mod replay;

pub use codec::{
    append_event, canonical_bytes, decode, encode, key_id, node_id, sign, signing_digest,
    NEWER_VERSION,
};
pub use replay::{check, check_request, replay, MAX_SKEW_SECS};

/// A marker no code path returns. Kept so that existing test helpers still compile.
pub const NOT_IMPLEMENTED: &str = "not yet implemented";

/// What kind of action needs a human decision (fixed vocabulary, doc section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ActionClass {
    /// Deleting anything.
    Delete,
    /// Spending money.
    Spend,
    /// Publishing (crates.io, GitHub, ...).
    Publish,
    /// Merging into a protected branch.
    Merge,
    /// Deploying.
    Deploy,
    /// A choice of direction.
    Direction,
    /// Changing a policy file.
    PolicyChange,
    /// Changing credentials or permissions.
    CredentialsChange,
}

impl ActionClass {
    /// All classes.
    pub const ALL: [ActionClass; 8] = [
        ActionClass::Delete,
        ActionClass::Spend,
        ActionClass::Publish,
        ActionClass::Merge,
        ActionClass::Deploy,
        ActionClass::Direction,
        ActionClass::PolicyChange,
        ActionClass::CredentialsChange,
    ];
    /// Wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            ActionClass::Delete => "delete",
            ActionClass::Spend => "spend",
            ActionClass::Publish => "publish",
            ActionClass::Merge => "merge",
            ActionClass::Deploy => "deploy",
            ActionClass::Direction => "direction",
            ActionClass::PolicyChange => "policy_change",
            ActionClass::CredentialsChange => "credentials_change",
        }
    }
    /// Parse a wire name.
    pub fn parse(s: &str) -> Option<ActionClass> {
        ActionClass::ALL.into_iter().find(|c| c.as_str() == s)
    }
    /// Hard-rule classes: an attestation can never open the gate for these (doc section 6).
    pub fn is_hard_rule(self) -> bool {
        matches!(
            self,
            ActionClass::Delete
                | ActionClass::Spend
                | ActionClass::Publish
                | ActionClass::CredentialsChange
        )
    }
}

/// Why a decision was a denial (fixed vocabulary).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasonCode {
    /// The requester may not do this.
    NotAuthorised,
    /// The subject is not what was described.
    WrongSubject,
    /// Too risky.
    TooRisky,
    /// Anything else.
    Other,
}

/// Who an actor is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// A person.
    Human,
    /// An AI agent.
    Ai,
    /// A service.
    Service,
}

/// What the event says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// Ask for approval of an exact subject.
    Request {
        /// Class of action.
        action_class: ActionClass,
        /// 64 hex: hash of the exact subject.
        subject_hash: String,
        /// Short token (commit SHA, stage id).
        subject_ref: String,
        /// How long an approval stays usable.
        valid_for_secs: u64,
        /// Version 2: the id of the node the request is for (see [`node_id`]), inside the derived request id. Version 1:
        /// none (such a request is bound to no node).
        node: Option<String>,
    },
    /// Approve a request.
    Approve {
        /// Key id of a keyless human the signer attests for.
        on_behalf_of: Option<String>,
        /// Hash of the chat reference (never the text).
        basis_hash: Option<String>,
    },
    /// Deny a request.
    Deny {
        /// Why.
        reason: ReasonCode,
        /// Attestation target, as for approvals.
        on_behalf_of: Option<String>,
        /// Hash of the chat reference.
        basis_hash: Option<String>,
    },
    /// The executor records that an approval was used.
    Consume,
}

/// An unsigned event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// Event format version: 1 (bound to no node), 2 (a request names its node) or 3 (its id covers the lifetime and the label too); the other
    /// events follow their request.
    pub version: u8,
    /// Request id (derived for requests).
    pub request_id: String,
    /// Signer's key id.
    pub actor: String,
    /// Unix seconds claimed by the signer.
    pub ts: u64,
    /// The event body.
    pub body: Body,
}

impl Event {
    /// A request event; computes the derived request id.
    pub fn request(
        actor: &str,
        ts: u64,
        class: ActionClass,
        subject_hash: &str,
        subject_ref: &str,
        valid_for_secs: u64,
    ) -> Event {
        Event {
            version: 1,
            request_id: codec::derive_request_id(actor, class, subject_hash, ts, None),
            actor: actor.into(),
            ts,
            body: Body::Request {
                action_class: class,
                subject_hash: subject_hash.into(),
                subject_ref: subject_ref.into(),
                valid_for_secs,
                node: None,
            },
        }
    }
    /// A version 2 request for the node whose id is `node` ([`node_id`] of its public key); computes the derived request
    /// id, which includes the node, so the approvals, denials and consumes that name it are bound to that node too.
    pub fn request_for_node(
        node: &str,
        actor: &str,
        ts: u64,
        class: ActionClass,
        subject_hash: &str,
        subject_ref: &str,
        valid_for_secs: u64,
    ) -> Event {
        Event {
            version: 2,
            request_id: codec::derive_request_id(actor, class, subject_hash, ts, Some(node)),
            actor: actor.into(),
            ts,
            body: Body::Request {
                action_class: class,
                subject_hash: subject_hash.into(),
                subject_ref: subject_ref.into(),
                valid_for_secs,
                node: Some(node.into()),
            },
        }
    }
    /// A version 3 request: its derived id covers every field, the lifetime and the label (`subject_ref`) too, so an approval of it is an
    /// approval of these terms. The label stays the requester's own word for the hash.
    pub fn request_v3(
        node: &str,
        actor: &str,
        ts: u64,
        class: ActionClass,
        subject_hash: &str,
        subject_ref: &str,
        valid_for_secs: u64,
    ) -> Event {
        Event {
            version: 3,
            request_id: codec::derive_request_id_v3(
                actor,
                class,
                subject_hash,
                ts,
                node,
                valid_for_secs,
                subject_ref,
            ),
            actor: actor.into(),
            ts,
            body: Body::Request {
                action_class: class,
                subject_hash: subject_hash.into(),
                subject_ref: subject_ref.into(),
                valid_for_secs,
                node: Some(node.into()),
            },
        }
    }
    /// The approval of `request`, in its version. It takes the request and not its id, so that whoever approves holds the terms (an
    /// id alone does not compile):
    ///
    /// ```compile_fail,E0308
    /// use entropa_approvals::Event;
    /// let _ = Event::approve_request("0123", "0123456789abcdef", 0, None, None);
    /// ```
    ///
    /// Refused when `request` is not a request, or not one whose id comes from its fields.
    pub fn approve_request(
        request: &Event,
        actor: &str,
        ts: u64,
        on_behalf_of: Option<&str>,
        basis_hash: Option<&str>,
    ) -> Result<Event, ApprovalError> {
        let answer = Event::approve(actor, ts, &request.request_id, on_behalf_of, basis_hash);
        answer.to(request)
    }
    /// The denial of `request`, made and refused like [`Event::approve_request`].
    pub fn deny_request(
        request: &Event,
        actor: &str,
        ts: u64,
        reason: ReasonCode,
        on_behalf_of: Option<&str>,
        basis_hash: Option<&str>,
    ) -> Result<Event, ApprovalError> {
        Event::deny(
            actor,
            ts,
            &request.request_id,
            reason,
            on_behalf_of,
            basis_hash,
        )
        .to(request)
    }
    /// The use of the approval of `request`, made and refused like [`Event::approve_request`].
    pub fn consume_request(request: &Event, actor: &str, ts: u64) -> Result<Event, ApprovalError> {
        Event::consume(actor, ts, &request.request_id).to(request)
    }
    /// This answer in the version of `request`, which must be a request whose fields and id are good.
    fn to(mut self, request: &Event) -> Result<Event, ApprovalError> {
        if !matches!(request.body, Body::Request { .. }) {
            return Err(ApprovalError::Invalid("not a request".into()));
        }
        codec::validate(request)?;
        self.version = request.version;
        Ok(self)
    }
    /// The same approval, denial or consume as a version 2 event, for a version 2 request (a request is made version 2
    /// only by [`Event::request_for_node`]).
    #[must_use]
    pub fn v2(mut self) -> Event {
        self.version = 2;
        self
    }
    /// An approval event.
    pub fn approve(
        actor: &str,
        ts: u64,
        request_id: &str,
        on_behalf_of: Option<&str>,
        basis_hash: Option<&str>,
    ) -> Event {
        Event {
            version: 1,
            request_id: request_id.into(),
            actor: actor.into(),
            ts,
            body: Body::Approve {
                on_behalf_of: on_behalf_of.map(Into::into),
                basis_hash: basis_hash.map(Into::into),
            },
        }
    }
    /// A denial event.
    pub fn deny(
        actor: &str,
        ts: u64,
        request_id: &str,
        reason: ReasonCode,
        on_behalf_of: Option<&str>,
        basis_hash: Option<&str>,
    ) -> Event {
        Event {
            version: 1,
            request_id: request_id.into(),
            actor: actor.into(),
            ts,
            body: Body::Deny {
                reason,
                on_behalf_of: on_behalf_of.map(Into::into),
                basis_hash: basis_hash.map(Into::into),
            },
        }
    }
    /// A consume event: the use of an approval, once. The requester records it before it acts, and acts only when it is recorded: a use that is
    /// refused means no action.
    pub fn consume(actor: &str, ts: u64, request_id: &str) -> Event {
        Event {
            version: 1,
            request_id: request_id.into(),
            actor: actor.into(),
            ts,
            body: Body::Consume,
        }
    }
}

/// An event with its signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEvent {
    /// The event.
    pub event: Event,
    /// ML-DSA-65 signature, hex.
    pub sig: String,
}

/// Errors from encoding, decoding and signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalError {
    /// Never produced by the crate (kept for test helpers).
    NotImplemented,
    /// The event or payload is malformed; `0` names the field, never the value.
    Invalid(String),
}

impl std::error::Error for ApprovalError {}

impl std::fmt::Display for ApprovalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApprovalError::NotImplemented => write!(f, "{NOT_IMPLEMENTED}"),
            ApprovalError::Invalid(m) => write!(f, "{m}"),
        }
    }
}

/// One registered actor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    /// Public key (hex); empty for a human who has no signing key yet.
    pub pubkey_hex: String,
    /// Role.
    pub role: Role,
    /// Classes this actor may decide.
    pub may_approve: Vec<ActionClass>,
    /// Keyless humans this actor may attest for (key ids).
    pub may_attest_for: Vec<String>,
    /// Log index from which the key is revoked.
    pub revoked_at: Option<usize>,
}

/// The actor directory (key id to actor).
#[derive(Debug, Clone, Default)]
pub struct Directory {
    /// Registered actors by key id.
    pub actors: BTreeMap<String, Actor>,
}

/// Why an event was rejected at replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    /// Not a valid approval event.
    Malformed,
    /// Signer not in the directory.
    UnknownActor,
    /// Key revoked at or before this index.
    RevokedKey,
    /// Signature does not verify.
    BadSignature,
    /// Approver may not decide this class (or is an AI/service without the right).
    NotAllowedApprover,
    /// Requester and approver are the same actor.
    SelfApproval,
    /// No earlier request with this id.
    NoSuchRequest,
    /// Decision or consume after the request's expiry.
    Expired,
    /// A decision for this request already exists.
    Superseded,
    /// Timestamp too far in the future.
    FutureTimestamp,
    /// Attestation not permitted for this actor or class.
    AttestationNotPermitted,
    /// Consume without a valid approval, twice, or by an actor other than the requester.
    BadConsume,
    /// An event of version 1 or 2 after one of version 3: ask again.
    OlderVersion,
}

/// A rejected record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejected {
    /// Log index of the record.
    pub index: usize,
    /// Why.
    pub reason: RejectReason,
}

/// Replayed approval state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    /// Records that looked like approval events but were not valid.
    pub rejected: Vec<Rejected>,
    pub(crate) requests: Vec<replay::ReqState>,
    /// A version 3 event stands in the log, whether it counts or not.
    pub(crate) version_3_begun: bool,
    /// For a request id: the first event naming it that was rejected.
    pub(crate) unsettled: BTreeMap<String, Rejected>,
    /// The first event dated further ahead than the clock given to [`replay`] allows, with its time.
    pub(crate) dated_ahead: Option<(usize, u64)>,
}

impl State {
    /// The first event that names this request and does not count, because of which it is never open. Undo the change of the directory that
    /// did it, or ask again.
    pub fn unsettled_by(&self, request_id: &str) -> Option<&Rejected> {
        self.unsettled.get(request_id)
    }

    /// The record number and the time of the first event that is dated more than [`MAX_SKEW_SECS`] ahead of the clock given to [`replay`],
    /// whoever signed it. Whoever records an event only after judging its time knows by it that this clock is behind, and opens nothing until it
    /// is right. In a log that takes events without judging them it says nothing about the clock: anybody can date an event ahead.
    pub fn dated_ahead(&self) -> Option<(usize, u64)> {
        self.dated_ahead
    }
}

/// Which action classes accept an attestation. The hard-rule classes (delete, spend, publish,
/// credentials_change) never do, whatever this lists (doc section 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationPolicy {
    /// Classes where "attested by" counts.
    pub accepted_for: Vec<ActionClass>,
}

/// The gate's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDecision {
    /// A valid approval exists.
    Allowed {
        /// Request id.
        request_id: String,
        /// Key id that signed the approval.
        approver: String,
        /// True when the approval is an attestation.
        attested: bool,
    },
    /// No valid approval.
    Blocked(BlockReason),
}

/// Why the gate blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockReason {
    /// No request at all.
    NoRequest,
    /// Requested, not decided.
    Pending,
    /// Denied.
    Denied,
    /// Approval expired.
    Expired,
    /// Approval already consumed.
    AlreadyUsed,
    /// A request exists for this class but for a different subject.
    SubjectMismatch,
    /// Approved only by attestation, which this class does not accept.
    AttestationNotAccepted,
    /// The request is of version 1 or 2 and the log has gone on to version 3: ask again.
    OlderVersion,
    /// It would be open, but an event that names this request does not count ([`State::unsettled_by`]), most often because the directory was
    /// changed after it was recorded. What it said is not known to be wrong, so the request stays shut.
    Unsettled,
    /// Approved and not used, but a key the approval rests on (the signer's, or the person's it speaks for) is revoked in the directory held,
    /// from whatever record number on: ask again.
    ApproverRevoked,
}
