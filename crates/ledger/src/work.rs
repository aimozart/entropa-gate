//! Work events: the project's own commits, test runs, merges and releases, as closed codes, ids, hashes and counts.
use crate::event::{work_shape, work_subject, EventFields, WorkMeta};
use crate::vocab::{Decision, Handle, Kind, LabelCode, ReasonCode, Tenant};
use crate::LedgerError;

/// The signed fields of a work event written by `handle` under the node key `key_id` at `ts`. Refused when the record does not
/// have the shape its event needs. The subject hash is taken over the canonical work block.
pub fn work_fields(
    meta: WorkMeta,
    handle: Handle,
    key_id: &str,
    ts: u64,
) -> Result<EventFields, LedgerError> {
    work_shape(&meta)?;
    if key_id.len() != 16
        || !key_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(LedgerError::Invalid(
            "key_id: must be 16 lowercase hex".into(),
        ));
    }
    Ok(EventFields {
        kind: Kind::WorkEvent,
        tenant: Tenant::Entropa,
        key_id: key_id.to_string(),
        handle,
        ts,
        subject_hash: work_subject(&meta),
        label: LabelCode::CodeChange,
        decision: Decision::Info,
        reason: ReasonCode::None,
        approval_ref: None,
        agent: None,
        role: None,
        attested_by: None,
        pubkey_fingerprint: None,
        evidence: None,
        work: Some(meta),
    })
}
