//! The Windows system calls (compiled on Windows only). Every `unsafe` block says why it is sound. Every buffer the system allocates
//! is released by a guard on every path (`LocalFree` for descriptors and strings, `CloseHandle` for the token), so an early return
//! cannot leak it. Errors carry a closed kind or a Win32 code, never a path.
use crate::{
    ace_holds_sid, entry_kind_of, error_of, inherited_of, sid_kind_from_lookup,
    sid_len_from_header, Entry, FileAcl, ReadError, SidInfo, SidKind,
};
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_NONE_MAPPED,
    ERROR_SUCCESS, HANDLE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetAce, GetLengthSid, GetTokenInformation, IsValidSid, LookupAccountSidW, TokenUser,
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

// the plain-Rust names in lib.rs must be the system's own values
const _: () = assert!(crate::ERROR_NONE_MAPPED == ERROR_NONE_MAPPED);
const _: () = assert!(crate::ERROR_INSUFFICIENT_BUFFER == ERROR_INSUFFICIENT_BUFFER);

/// Most entries read from one list; a longer list is refused as malformed (a key file's list has a handful).
const MAX_ENTRIES: u32 = 1024;
/// Most UTF-16 units accepted for an account or domain name buffer.
const MAX_NAME: u32 = 4096;

/// Frees a block the system allocated with LocalAlloc (a security descriptor, a string SID) when dropped.
struct LocalBox(*mut c_void);
impl Drop for LocalBox {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer was returned by a system call documented to allocate it with LocalAlloc (GetNamedSecurityInfoW's
            // descriptor, ConvertSidToStringSidW's string), it is not null, it is owned by this guard alone and freed exactly once here.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

/// Closes a handle when dropped.
struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the handle was opened by OpenProcessToken for this guard, is not null, and is closed exactly once here.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

fn last_error() -> u32 {
    // SAFETY: GetLastError takes no arguments and only reads the calling thread's last-error value.
    unsafe { GetLastError() }
}

/// The SID's string form and account type.
///
/// # Safety
/// `sid` must point to a valid SID that stays alive for the whole call.
unsafe fn sid_info(sid: PSID) -> Result<SidInfo, ReadError> {
    if sid.is_null() {
        return Err(ReadError::Malformed);
    }
    // SAFETY: the caller guarantees `sid` points to a SID alive for this call; IsValidSid only reads it.
    if unsafe { IsValidSid(sid) } == 0 {
        return Err(ReadError::Malformed);
    }
    let mut wide: *mut u16 = std::ptr::null_mut();
    // SAFETY: `sid` is a valid SID (checked above); `wide` is a valid out-pointer. On success the system stores a LocalAlloc'd,
    // NUL-terminated string in it, which the guard below frees.
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut wide) };
    if ok == 0 || wide.is_null() {
        return Err(error_of(last_error()));
    }
    let owned = LocalBox(wide.cast());
    let mut len = 0usize;
    // SAFETY: `wide` is the NUL-terminated string the system just returned (alive until `owned` drops at the end of this function);
    // the loop reads up to and including its terminating NUL and never past it. A string SID is short, so 256 units bounds the walk.
    while len < 256 && unsafe { *wide.add(len) } != 0 {
        len += 1;
    }
    if len == 256 {
        return Err(ReadError::Malformed);
    }
    // SAFETY: `wide` holds at least `len` initialised u16 units (counted above) and stays alive while the slice is used here.
    let text = String::from_utf16(unsafe { std::slice::from_raw_parts(wide, len) })
        .map_err(|_| ReadError::Malformed)?;
    drop(owned);

    // the account type: first ask for the buffer sizes, then look up with buffers of that size
    let mut name_len: u32 = 0;
    let mut dom_len: u32 = 0;
    let mut use_: i32 = 0;
    // SAFETY: `sid` is valid; the name buffers are null with sizes 0, which the call documents as a request for the needed sizes;
    // all out-pointers are to live locals.
    let ok = unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            sid,
            std::ptr::null_mut(),
            &mut name_len,
            std::ptr::null_mut(),
            &mut dom_len,
            &mut use_,
        )
    };
    let kind = if ok != 0 {
        sid_kind_from_lookup(Ok(use_ as u32))?
    } else {
        let e = last_error();
        if e != ERROR_INSUFFICIENT_BUFFER {
            // ERROR_INSUFFICIENT_BUFFER is the expected answer to the size request; ERROR_NONE_MAPPED (no account) maps to an unknown kind
            sid_kind_from_lookup(Err(e))?
        } else {
            if name_len == 0 || dom_len == 0 || name_len > MAX_NAME || dom_len > MAX_NAME {
                return Err(ReadError::Malformed);
            }
            let mut name = vec![0u16; name_len as usize];
            let mut dom = vec![0u16; dom_len as usize];
            // SAFETY: `sid` is valid; `name` and `dom` are live buffers of exactly `name_len` and `dom_len` units, the sizes passed;
            // all out-pointers are to live locals.
            let ok = unsafe {
                LookupAccountSidW(
                    std::ptr::null(),
                    sid,
                    name.as_mut_ptr(),
                    &mut name_len,
                    dom.as_mut_ptr(),
                    &mut dom_len,
                    &mut use_,
                )
            };
            if ok != 0 {
                sid_kind_from_lookup(Ok(use_ as u32))?
            } else {
                sid_kind_from_lookup(Err(last_error()))?
            }
        }
    };
    Ok(SidInfo { text, kind })
}

/// Read a file's owner and discretionary access list.
pub fn read_file_acl(path: &Path) -> Result<FileAcl, ReadError> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(ReadError::Malformed);
    }
    wide.push(0);
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `wide` is a NUL-terminated UTF-16 path alive for the call; the owner, list and descriptor out-pointers are live locals;
    // the group and system-list pointers are null, which the call accepts when that information is not requested. On success the
    // descriptor is LocalAlloc'd and `owner` and `dacl` point into it; the guard below frees it after both are read.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    let _sd = LocalBox(sd);
    if rc != ERROR_SUCCESS {
        return Err(error_of(rc));
    }
    if owner.is_null() {
        return Err(ReadError::NoOwner);
    }
    // SAFETY: `owner` points into the descriptor held by `_sd`, which lives until the end of this function.
    let owner = unsafe { sid_info(owner) }?;
    if dacl.is_null() {
        return Ok(FileAcl {
            owner,
            entries: None,
        });
    }
    // SAFETY: `dacl` is non-null and points to the ACL inside the descriptor held by `_sd`; only its header field is read.
    let count = u32::from(unsafe { (*dacl).AceCount });
    if count > MAX_ENTRIES {
        return Err(ReadError::Malformed);
    }
    let mut entries = Vec::with_capacity(count as usize);
    for i in 0..count {
        let mut ace: *mut c_void = std::ptr::null_mut();
        // SAFETY: `dacl` is a valid ACL (held by `_sd`) and `i` is below its entry count; `ace` is a live out-pointer that receives a
        // pointer into the same ACL.
        if unsafe { GetAce(dacl, i, &mut ace) } == 0 || ace.is_null() {
            return Err(error_of(last_error()));
        }
        // SAFETY: GetAce returned a pointer to an entry inside the ACL; every entry starts with an ACE_HEADER.
        let header = unsafe { *(ace as *const ACE_HEADER) };
        let kind = entry_kind_of(header.AceType);
        let inherited = inherited_of(header.AceFlags);
        let (mask, sid) = match kind {
            crate::EntryKind::Allow | crate::EntryKind::Deny => {
                if (header.AceSize as usize) < std::mem::size_of::<ACCESS_ALLOWED_ACE>() {
                    return Err(ReadError::Malformed);
                }
                let a = ace as *const ACCESS_ALLOWED_ACE;
                // SAFETY: allow and deny entries share the ACCESS_ALLOWED_ACE layout (header, mask, SID start), and the entry's own
                // size was checked to cover that struct; the mask is a plain read inside it.
                let mask = unsafe { (*a).Mask };
                let off = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
                // the entry must hold the SID's fixed 8-byte header before its sub-authority count is read
                if !ace_holds_sid(header.AceSize, off, 8) {
                    return Err(ReadError::Malformed);
                }
                let sid_ptr = (ace as *const u8).wrapping_add(off);
                // SAFETY: the entry holds at least `off + 8` bytes (checked just above), so byte `off + 1` (the SID's sub-authority
                // count) lies inside the entry, inside the ACL held by `_sd`.
                let sub = unsafe { *sid_ptr.add(1) };
                let need = sid_len_from_header(sub);
                // the whole SID, as its header gives its length, must lie inside the entry before anything walks it
                if !ace_holds_sid(header.AceSize, off, need) {
                    return Err(ReadError::Malformed);
                }
                let psid = sid_ptr as PSID;
                // SAFETY: the `need` bytes from `psid` lie inside the entry (checked above), and IsValidSid reads no more than the
                // header says; it only reads.
                if unsafe { IsValidSid(psid) } == 0 {
                    return Err(ReadError::Malformed);
                }
                // SAFETY: `psid` is a valid SID (just checked) lying inside the entry; GetLengthSid only reads its header.
                if unsafe { GetLengthSid(psid) } != need {
                    return Err(ReadError::Malformed);
                }
                // SAFETY: `psid` is a valid SID of `need` bytes, all inside the entry within the ACL held by `_sd`, which outlives
                // this call.
                let sid = unsafe { sid_info(psid) }?;
                (mask, sid)
            }
            // an entry type the rule does not know: its SID is not read (its layout differs), and the rule refuses it anyway
            crate::EntryKind::Other(_) => (
                0,
                SidInfo {
                    text: String::new(),
                    kind: SidKind::Unknown(0),
                },
            ),
        };
        entries.push(Entry {
            kind,
            sid,
            mask,
            inherited,
        });
    }
    Ok(FileAcl {
        owner,
        entries: Some(entries),
    })
}

/// The current user's SID (from the process token).
pub fn current_user() -> Result<SidInfo, ReadError> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no closing; `token` is a live out-pointer, and the handle it
    // receives on success is closed by the guard below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(ReadError::TokenUnavailable);
    }
    let _token = Handle(token);
    let mut need: u32 = 0;
    // SAFETY: a null buffer of length 0 asks for the needed size, written to the live local `need`.
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut need);
    }
    if need == 0 || need > 64 * 1024 {
        return Err(ReadError::TokenUnavailable);
    }
    // u64 elements so the buffer is aligned for TOKEN_USER (pointer-aligned)
    let mut buf = vec![0u64; (need as usize).div_ceil(8)];
    // SAFETY: `buf` is a live, 8-byte aligned buffer of at least `need` bytes, the length passed; `need` is a live out-pointer.
    if unsafe { GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), need, &mut need) }
        == 0
    {
        return Err(ReadError::TokenUnavailable);
    }
    // SAFETY: on success the buffer starts with a TOKEN_USER whose SID pointer points into the same buffer, which stays alive (and
    // unmoved) until the end of this function, after `sid_info` has copied what it needs.
    let sid = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
    // SAFETY: as above, `sid` points into `buf`, alive for this call.
    unsafe { sid_info(sid) }
}
