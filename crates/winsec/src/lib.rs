//! A file's owner and access list on Windows, read as plain data.
//!
//! This crate is the only place in the workspace allowed to hold `unsafe` code, and that code is compiled on Windows only (`win`
//! module). Everything else here is plain, safe Rust that runs on every platform: the mapping of the system's numeric SID types,
//! entry types and error codes onto closed values, so those tables are tested on Linux. The crate knows nothing of key files or of
//! the owner-only rule: it returns data, and the caller decides. No path or file content is ever put into an error.
#![cfg_attr(not(windows), forbid(unsafe_code))]

/// Compiles the example in the README.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExample;

/// The account type of a SID, as the system's SID_NAME_USE value maps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidKind {
    /// SidTypeUser (1).
    User,
    /// SidTypeGroup (2).
    Group,
    /// SidTypeAlias (4): a local alias such as Administrators.
    Alias,
    /// SidTypeWellKnownGroup (5): Everyone, Authenticated Users, LocalSystem.
    WellKnownGroup,
    /// Any other value, or a SID no account maps to. The raw value is kept (0 when no account maps to it).
    Unknown(u32),
}

/// The type of one access entry, as the entry header's type byte maps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// ACCESS_ALLOWED_ACE_TYPE (0).
    Allow,
    /// ACCESS_DENIED_ACE_TYPE (1).
    Deny,
    /// Any other type (object, callback, audit, ...). The raw byte is kept.
    Other(u8),
}

/// A SID in string form with its account type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidInfo {
    /// `S-1-...`.
    pub text: String,
    /// The account type.
    pub kind: SidKind,
}

/// One access entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Allow, deny or other.
    pub kind: EntryKind,
    /// Whom it names (for an `Other` entry the SID is not read: empty text, kind `Unknown(0)`).
    pub sid: SidInfo,
    /// The access mask.
    pub mask: u32,
    /// The entry was inherited from the folder (INHERITED_ACE flag).
    pub inherited: bool,
}

/// A file's owner and discretionary access list. `entries: None` is a NULL list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileAcl {
    /// The owner.
    pub owner: SidInfo,
    /// The access list; `None` when the descriptor has a NULL list.
    pub entries: Option<Vec<Entry>>,
}

/// Why reading failed (closed; never holds a path or file content).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    /// The file or a folder on its path does not exist.
    NotFound,
    /// The caller may not read the file's security information.
    AccessDenied,
    /// The descriptor has no owner.
    NoOwner,
    /// The descriptor or an entry in it is not in a shape this crate reads.
    Malformed,
    /// The current user's token could not be read.
    TokenUnavailable,
    /// Not Windows: nothing is read.
    Unsupported,
    /// Any other system error (the Win32 error code).
    Other(u32),
}

/// SID_NAME_USE value to a closed kind.
pub fn sid_kind_of(sid_name_use: u32) -> SidKind {
    match sid_name_use {
        1 => SidKind::User,
        2 => SidKind::Group,
        4 => SidKind::Alias,
        5 => SidKind::WellKnownGroup,
        v => SidKind::Unknown(v),
    }
}

/// Entry header type byte to a closed kind.
pub fn entry_kind_of(ace_type: u8) -> EntryKind {
    match ace_type {
        0 => EntryKind::Allow,
        1 => EntryKind::Deny,
        t => EntryKind::Other(t),
    }
}

/// The INHERITED_ACE bit of an entry header's flags byte.
pub fn inherited_of(ace_flags: u8) -> bool {
    ace_flags & 0x10 != 0
}

/// ERROR_NONE_MAPPED: no account maps to the SID (also checked against the system's constant on Windows).
pub const ERROR_NONE_MAPPED: u32 = 1332;
/// ERROR_INSUFFICIENT_BUFFER: the answer to a size request (also checked against the system's constant on Windows).
pub const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// The length in bytes of a SID with `sub_authority_count` sub-authorities: an 8-byte header and 4 bytes per sub-authority.
pub fn sid_len_from_header(sub_authority_count: u8) -> u32 {
    8 + 4 * u32::from(sub_authority_count)
}

/// Whether an access entry of `ace_size` bytes holds the whole SID that starts `sid_offset` bytes into it and is `sid_len` bytes
/// long. A zero length, an end past the entry, or an overflow is false.
pub fn ace_holds_sid(ace_size: u16, sid_offset: usize, sid_len: u32) -> bool {
    sid_len != 0
        && usize::try_from(sid_len)
            .ok()
            .and_then(|l| sid_offset.checked_add(l))
            .is_some_and(|end| end <= usize::from(ace_size))
}

/// A Win32 error code to a closed error.
pub fn error_of(code: u32) -> ReadError {
    match code {
        2 | 3 => ReadError::NotFound,
        5 => ReadError::AccessDenied,
        c => ReadError::Other(c),
    }
}

/// The outcome of looking up a SID's account: its type, or the error code. A SID that no account maps to
/// (ERROR_NONE_MAPPED, 1332) is a SID of unknown kind, not a failure; any other error is a failure.
pub fn sid_kind_from_lookup(result: Result<u32, u32>) -> Result<SidKind, ReadError> {
    match result {
        Ok(u) => Ok(sid_kind_of(u)),
        Err(ERROR_NONE_MAPPED) => Ok(SidKind::Unknown(0)),
        Err(c) => Err(error_of(c)),
    }
}

#[cfg(windows)]
mod win;
#[cfg(windows)]
pub use win::{current_user, read_file_acl};

/// Read a file's owner and access list. Not Windows: always `Unsupported`.
#[cfg(not(windows))]
pub fn read_file_acl(_path: &std::path::Path) -> Result<FileAcl, ReadError> {
    Err(ReadError::Unsupported)
}

/// The current user's SID. Not Windows: always `Unsupported`.
#[cfg(not(windows))]
pub fn current_user() -> Result<SidInfo, ReadError> {
    Err(ReadError::Unsupported)
}
