//! Deterministic replay of the log into approval state, and the pure gate.

use crate::{codec, decode, signing_digest};
use crate::{
    ActionClass, Actor, AttestationPolicy, BlockReason, Body, Directory, Event, GateDecision,
    RejectReason, Rejected, State,
};
use entropa_core::transparency_log::{decode_record, TransparencyLog};
use entropa_core::verify_hex;

/// How far an event's own time may be from the clock that judges it: replay refuses an event more than this ahead of `now`,
/// and a writer refuses one more than this behind its clock or the newest event it has recorded.
pub const MAX_SKEW_SECS: u64 = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Decided {
    approved: bool,
    signer: String,
    attested: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReqState {
    version: u8,
    request_id: String,
    requester: String,
    class: ActionClass,
    subject_hash: String,
    ts: u64,
    valid_for_secs: u64,
    decision: Option<Decided>,
    consumed: bool,
}

fn reject(state: &mut State, index: usize, reason: RejectReason) {
    state.rejected.push(Rejected { index, reason });
}

/// An event that can be read is rejected: the request it names is unsettled from there on, whatever the reason.
fn reject_event(state: &mut State, index: usize, reason: RejectReason, e: &Event) {
    reject(state, index, reason);
    let of = state.unsettled.entry(e.request_id.clone());
    of.or_insert(Rejected { index, reason });
}

/// Replay every record of the log in order. Records that are not approval events are ignored;
/// approval records that break a rule are listed in `rejected` with the reason.
pub fn replay(log: &TransparencyLog, directory: &Directory, now: u64) -> State {
    let mut state = State::default();
    for index in 0..log.len() {
        let Some(bytes) = log.record(index) else {
            continue;
        };
        let Ok((payload, Some(label))) = decode_record(bytes) else {
            continue;
        };
        if !label.starts_with("approval.") {
            continue;
        }
        let Ok(signed) = decode(&payload) else {
            reject(&mut state, index, RejectReason::Malformed);
            continue;
        };
        if label != format!("approval.{}", type_of(&signed.event)) {
            reject_event(&mut state, index, RejectReason::Malformed, &signed.event);
            continue;
        }
        if let Err(reason) = apply(
            &mut state,
            directory,
            index,
            &signed.event,
            &signed.sig,
            now,
        ) {
            reject_event(&mut state, index, reason, &signed.event);
        }
    }
    state
}

fn type_of(e: &Event) -> &'static str {
    match e.body {
        Body::Request { .. } => "request",
        Body::Approve { .. } => "approve",
        Body::Deny { .. } => "deny",
        Body::Consume => "consume",
    }
}

fn apply(
    state: &mut State,
    dir: &Directory,
    index: usize,
    e: &Event,
    sig: &str,
    now: u64,
) -> Result<(), RejectReason> {
    let signer: &Actor = dir.actors.get(&e.actor).ok_or(RejectReason::UnknownActor)?;
    if signer.pubkey_hex.is_empty() {
        return Err(RejectReason::BadSignature); // a keyless human cannot sign
    }
    if signer.revoked_at.is_some_and(|at| at <= index) {
        return Err(RejectReason::RevokedKey);
    }
    if !verify_hex(&signer.pubkey_hex, &signing_digest(e), sig) {
        return Err(RejectReason::BadSignature);
    }
    if e.ts > now.saturating_add(MAX_SKEW_SECS) {
        return Err(RejectReason::FutureTimestamp);
    }
    match &e.body {
        Body::Request {
            action_class,
            subject_hash,
            subject_ref: _,
            valid_for_secs,
            node,
        } => {
            if e.request_id
                != codec::derive_request_id(
                    &e.actor,
                    *action_class,
                    subject_hash,
                    e.ts,
                    node.as_deref(),
                )
                || state.requests.iter().any(|r| r.request_id == e.request_id)
            {
                return Err(RejectReason::Malformed);
            }
            state.requests.push(ReqState {
                version: e.version,
                request_id: e.request_id.clone(),
                requester: e.actor.clone(),
                class: *action_class,
                subject_hash: subject_hash.clone(),
                ts: e.ts,
                valid_for_secs: *valid_for_secs,
                decision: None,
                consumed: false,
            });
            Ok(())
        }
        Body::Approve { on_behalf_of, .. } | Body::Deny { on_behalf_of, .. } => {
            let approved = matches!(e.body, Body::Approve { .. });
            let req = state
                .requests
                .iter_mut()
                .find(|r| r.request_id == e.request_id)
                .ok_or(RejectReason::NoSuchRequest)?;
            // an event answers a request of its own version only
            if req.version != e.version {
                return Err(RejectReason::Malformed);
            }
            if req.decision.is_some() {
                return Err(RejectReason::Superseded);
            }
            // who decides: the signer, or the keyless human the signer attests for
            let principal: &Actor = match on_behalf_of {
                Some(target) => {
                    if !signer.may_attest_for.contains(target) {
                        return Err(RejectReason::AttestationNotPermitted);
                    }
                    let principal = dir
                        .actors
                        .get(target)
                        .ok_or(RejectReason::AttestationNotPermitted)?;
                    // the attestation speaks in the principal's name: a revoked principal gives nothing to speak for
                    if principal.revoked_at.is_some_and(|at| at <= index) {
                        return Err(RejectReason::RevokedKey);
                    }
                    principal
                }
                None => signer,
            };
            if !principal.may_approve.contains(&req.class) {
                return Err(RejectReason::NotAllowedApprover);
            }
            if e.actor == req.requester || on_behalf_of.as_deref() == Some(req.requester.as_str()) {
                return Err(RejectReason::SelfApproval);
            }
            if e.ts > req.ts.saturating_add(req.valid_for_secs) {
                return Err(RejectReason::Expired);
            }
            req.decision = Some(Decided {
                approved,
                signer: e.actor.clone(),
                attested: on_behalf_of.is_some(),
            });
            Ok(())
        }
        Body::Consume => {
            let req = state
                .requests
                .iter_mut()
                .find(|r| r.request_id == e.request_id)
                .ok_or(RejectReason::BadConsume)?;
            if req.version != e.version {
                return Err(RejectReason::Malformed);
            }
            // only the requester uses its approval: another actor (an approver, a service) cannot use it up for it
            if e.actor != req.requester {
                return Err(RejectReason::BadConsume);
            }
            if e.ts > req.ts.saturating_add(req.valid_for_secs) {
                return Err(RejectReason::Expired);
            }
            match &req.decision {
                Some(d) if d.approved && !req.consumed => {
                    req.consumed = true;
                    Ok(())
                }
                _ => Err(RejectReason::BadConsume),
            }
        }
    }
}

fn evaluate(state: &State, req: &ReqState, now: u64, policy: &AttestationPolicy) -> GateDecision {
    let Some(d) = &req.decision else {
        return GateDecision::Blocked(BlockReason::Pending);
    };
    if !d.approved {
        return GateDecision::Blocked(BlockReason::Denied);
    }
    if req.consumed {
        return GateDecision::Blocked(BlockReason::AlreadyUsed);
    }
    if now > req.ts.saturating_add(req.valid_for_secs) {
        return GateDecision::Blocked(BlockReason::Expired);
    }
    // An attestation opens the gate for `direction` only: never for the hard-rule
    // classes, and never for any other class either, whatever the policy lists. The policy can only
    // narrow this further.
    if d.attested
        && (req.class != ActionClass::Direction
            || req.class.is_hard_rule()
            || !policy.accepted_for.contains(&req.class))
    {
        return GateDecision::Blocked(BlockReason::AttestationNotAccepted);
    }
    // an event that stopped counting may have been the use, or the denial: not known to be wrong, so nothing is opened over it
    if state.unsettled.contains_key(&req.request_id) {
        return GateDecision::Blocked(BlockReason::Unsettled);
    }
    GateDecision::Allowed {
        request_id: req.request_id.clone(),
        approver: d.signer.clone(),
        attested: d.attested,
    }
}

/// Ask the gate whether an action of `class` on exactly `subject_hash` is approved at `now`.
///
/// `Allowed` is not yet leave to act: record the use first ([`Event::consume`]), and act only when it is recorded. Between this answer and
/// the use the directory or the log can change; a refused use means no action.
///
/// A request that an event names which does not count is never `Allowed` ([`State::unsettled_by`]). So a program that puts events into its log
/// without asking [`replay`] first whether they count lets anybody shut a request.
pub fn check(
    state: &State,
    class: ActionClass,
    subject_hash: &str,
    now: u64,
    policy: &AttestationPolicy,
) -> GateDecision {
    let of_class: Vec<&ReqState> = state.requests.iter().filter(|r| r.class == class).collect();
    if of_class.is_empty() {
        return GateDecision::Blocked(BlockReason::NoRequest);
    }
    let matching: Vec<&&ReqState> = of_class
        .iter()
        .filter(|r| r.subject_hash == subject_hash)
        .collect();
    if matching.is_empty() {
        return GateDecision::Blocked(BlockReason::SubjectMismatch);
    }
    let results: Vec<GateDecision> = matching
        .iter()
        .map(|r| evaluate(state, r, now, policy))
        .collect();
    results
        .iter()
        .find(|d| matches!(d, GateDecision::Allowed { .. }))
        .or_else(|| results.last())
        .cloned()
        .unwrap_or(GateDecision::Blocked(BlockReason::NoRequest))
}
