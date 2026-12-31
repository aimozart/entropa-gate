//! The ledger header `ledger.id`: the ledger's log id (32 bytes, chosen once when the ledger is made) and its role, as strict
//! JSON `{"log_id":"<64 lower-case hex>","role":"<role>","format":3}`. It is only a label: every v3 checkpoint line signs the log
//! id and role itself, and each must equal the header. A ledger without v3 lines may have no header; a header that is present
//! must be valid whatever the lines are.
use crate::LedgerError;
use entropa_core::anchor::{role_ok, AnyCheckpoint};
use entropa_core::merkle::Hash;
use std::io::Read;
use std::path::Path;

/// The header's file name in the ledger directory.
pub const HEADER_FILE: &str = "ledger.id";
/// The format of a header that names a log, the only one [`parse_header`] takes.
pub const HEADER_FORMAT: u64 = 3;
/// The header of a ledger that holds version 2 records, or is about to: its one text. It names no log id, so it stands for no header
/// where a v3 checkpoint needs one. A program that does not know it does not open the ledger, and so cannot append version 1 records.
pub const RECORDS_2_HEADER: &str = r#"{"format":4,"records":2}"#;
/// A header longer than this is refused unread.
pub(crate) const MAX_HEADER_BYTES: u64 = 1024;

/// What the header says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerId {
    /// The ledger's log id.
    pub log_id: Hash,
    /// The ledger's role.
    pub role: String,
}

/// Said of a header that is none of the texts there can be.
pub const HEADER_NOT_VALID: &str = "the ledger header is not valid: the file ledger.id is wrong, and nothing is said of the records \
     (docs/RUNBOOK-FAILURES.md, `the ledger header is not valid`)";

fn bad() -> LedgerError {
    LedgerError::Corrupt(HEADER_NOT_VALID.into())
}

/// Whether the header of the ledger in `dir` says that it holds version 2 records ([`RECORDS_2_HEADER`]).
pub fn says_records_2(dir: &Path) -> Result<bool, LedgerError> {
    Ok(read_text(dir)?.is_some_and(|t| t == RECORDS_2_HEADER))
}

/// [`says_records_2`] for a writer of version 1 records: a header that is none of the texts there can be is an error here.
pub(crate) fn closes_version_1(dir: &Path) -> Result<bool, LedgerError> {
    let text = read_text(dir)?;
    text.as_deref().map(parse_any_header).transpose()?;
    Ok(text.is_some_and(|t| t == RECORDS_2_HEADER))
}

/// The header of the ledger in `dir`: `None` when there is no header file, or only [`RECORDS_2_HEADER`]; refused when it is not exactly the strict shape.
pub fn read_header(dir: &Path) -> Result<Option<LedgerId>, LedgerError> {
    match read_text(dir)? {
        None => Ok(None),
        Some(text) => parse_any_header(&text),
    }
}

/// [`parse_header`], and `None` for [`RECORDS_2_HEADER`].
pub(crate) fn parse_any_header(text: &str) -> Result<Option<LedgerId>, LedgerError> {
    if text == RECORDS_2_HEADER {
        return Ok(None);
    }
    parse_header(text).map(Some)
}

pub(crate) fn read_text(dir: &Path) -> Result<Option<String>, LedgerError> {
    let f = match entropa_core::key_read::open_regular(&dir.join(HEADER_FILE)) {
        Ok(f) => f,
        // nothing at all has that name: a link that leads nowhere is a header that cannot be read
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                && std::fs::symlink_metadata(dir.join(HEADER_FILE))
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(None)
        }
        Err(_) => return Err(LedgerError::Io("the ledger header cannot be read".into())),
    };
    let mut text = String::new();
    f.take(MAX_HEADER_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|_| bad())?;
    if text.len() as u64 > MAX_HEADER_BYTES {
        return Err(bad());
    }
    Ok(Some(text))
}

/// The header text in its strict shape: a repeated key, another key, a format other than the number 3, a log id that is not 64
/// lower-case hex digits, or a role outside the closed shape is refused.
pub fn parse_header(text: &str) -> Result<LedgerId, LedgerError> {
    let v = entropa_witness::strict_json::from_str(text).map_err(|_| bad())?;
    let obj = v.as_object().ok_or_else(bad)?;
    if obj.len() != 3
        || !["log_id", "role", "format"]
            .iter()
            .all(|k| obj.contains_key(*k))
    {
        return Err(bad());
    }
    if obj["format"].as_u64() != Some(HEADER_FORMAT) {
        return Err(bad());
    }
    let hex_id = obj["log_id"].as_str().ok_or_else(bad)?;
    if hex_id.len() != 64
        || !hex_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(bad());
    }
    let mut log_id = [0u8; 32];
    hex::decode_to_slice(hex_id, &mut log_id).map_err(|_| bad())?;
    let role = obj["role"].as_str().ok_or_else(bad)?;
    if !role_ok(role) {
        return Err(bad());
    }
    Ok(LedgerId {
        log_id,
        role: role.to_string(),
    })
}

/// The v3 checkpoints agree with the header: if there is any v3 checkpoint, there is a header, and every v3 checkpoint names its
/// log id and role.
pub fn check_header(
    header: Option<&LedgerId>,
    checkpoints: &[AnyCheckpoint],
) -> Result<(), LedgerError> {
    for cp in checkpoints {
        if let AnyCheckpoint::V3(c) = cp {
            let Some(h) = header else {
                return Err(LedgerError::Corrupt(
                    "a v3 checkpoint without the ledger header".into(),
                ));
            };
            if c.log_id != h.log_id || c.role != h.role {
                return Err(LedgerError::Corrupt(
                    "a v3 checkpoint names another ledger than the header".into(),
                ));
            }
        }
    }
    Ok(())
}
