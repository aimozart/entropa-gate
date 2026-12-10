//! Work events: the project's own commits, test runs, merges and releases, as closed codes, ids, hashes and counts.
use crate::event::{EventFields, WorkMeta};
use crate::vocab::Handle;
use crate::LedgerError;

/// The signed fields of a work event written by `handle` under the node key `key_id` at `ts`. Refused when the record does not
/// have the shape its event needs.
pub fn work_fields(
    _meta: WorkMeta,
    _handle: Handle,
    _key_id: &str,
    _ts: u64,
) -> Result<EventFields, LedgerError> {
    Err(LedgerError::Invalid(crate::NOT_IMPLEMENTED.into()))
}
