//! The owner-only rule for a key file on Windows, as a pure decision over a model of the file's security descriptor. The system calls that
//! read a real descriptor live elsewhere (Windows only); this module has no `unsafe` and runs on every platform, so the rule is tested here.
//!
//! Rules: the owner is the current user; the access list (inherited entries included) allows no one but the current user and LocalSystem;
//! a deny entry never makes an allow entry for another principal acceptable; a missing (NULL) or empty list, an unknown SID type, an unknown
//! entry type or any error while reading is a refusal.

/// LocalSystem.
pub const SYSTEM_SID: &str = "S-1-5-18";

/// What kind of account a SID names (as the system reports it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidType {
    /// A user account.
    User,
    /// A group (domain or local).
    Group,
    /// A well-known group (Everyone, Authenticated Users, LocalSystem).
    WellKnownGroup,
    /// A local alias (Administrators, Users).
    Alias,
    /// Any type this rule does not know.
    Unknown,
}

/// A SID in its string form and its type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sid {
    /// `S-1-...`.
    pub text: String,
    /// The account type.
    pub kind: SidType,
}

/// The kind of an access entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AceKind {
    /// Grants access.
    Allow,
    /// Denies access.
    Deny,
    /// Any other entry type (audit, object, callback ...): not understood, refused.
    Other,
}

/// One access entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ace {
    /// Allow, deny or other.
    pub kind: AceKind,
    /// Whom it names.
    pub sid: Sid,
    /// The access mask (any non-zero allow counts).
    pub mask: u32,
    /// Inherited from the folder (judged like an explicit entry).
    pub inherited: bool,
}

/// A key file's owner and access list. `dacl: None` is a NULL list (everyone, full access).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFileAcl {
    /// The owner.
    pub owner: Sid,
    /// The access list.
    pub dacl: Option<Vec<Ace>>,
}

/// Why a key file was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The owner is not the current user.
    OwnerNotCurrentUser,
    /// A NULL access list: everyone has full access.
    NullDacl,
    /// An empty access list: no one, not even the owner, is allowed.
    EmptyDacl,
    /// An allow entry for someone other than the current user or LocalSystem (the SID).
    OtherPrincipal(String),
    /// A SID of a type this rule does not know.
    UnknownSidType,
    /// An entry type this rule does not know.
    UnknownAceType,
    /// The descriptor could not be read.
    ApiError,
}

/// Decide whether `acl` keeps the key file to `me` (and LocalSystem).
pub fn decide(acl: &KeyFileAcl, me: &Sid) -> Result<(), Refusal> {
    let Some(aces) = &acl.dacl else {
        return Err(Refusal::NullDacl);
    };
    // nothing is judged on an entry or SID the rule does not understand, wherever it appears
    if acl.owner.kind == SidType::Unknown || aces.iter().any(|a| a.sid.kind == SidType::Unknown) {
        return Err(Refusal::UnknownSidType);
    }
    if aces.iter().any(|a| a.kind == AceKind::Other) {
        return Err(Refusal::UnknownAceType);
    }
    if acl.owner.text != me.text {
        return Err(Refusal::OwnerNotCurrentUser);
    }
    if aces.is_empty() {
        return Err(Refusal::EmptyDacl);
    }
    // every allow entry, explicit or inherited, must name the current user or LocalSystem; deny entries are never weighed against it
    for a in aces {
        if a.kind == AceKind::Allow
            && a.mask != 0
            && a.sid.text != me.text
            && a.sid.text != SYSTEM_SID
        {
            return Err(Refusal::OtherPrincipal(a.sid.text.clone()));
        }
    }
    Ok(())
}

/// As [`decide`], for the result of reading the descriptor: a read error is a refusal.
pub fn decide_read<E>(read: Result<KeyFileAcl, E>, me: &Sid) -> Result<(), Refusal> {
    match read {
        Ok(a) => decide(&a, me),
        Err(_) => Err(Refusal::ApiError),
    }
}

/// A SID as read by `entropa-winsec`, in this rule's model (an account type this rule does not know becomes `Unknown`).
pub fn sid_from_winsec(s: &entropa_winsec::SidInfo) -> Sid {
    use entropa_winsec::SidKind;
    Sid {
        text: s.text.clone(),
        kind: match s.kind {
            SidKind::User => SidType::User,
            SidKind::Group => SidType::Group,
            SidKind::Alias => SidType::Alias,
            SidKind::WellKnownGroup => SidType::WellKnownGroup,
            SidKind::Unknown(_) => SidType::Unknown,
        },
    }
}

/// A descriptor as read by `entropa-winsec`, in this rule's model.
pub fn acl_from_winsec(a: &entropa_winsec::FileAcl) -> KeyFileAcl {
    use entropa_winsec::EntryKind;
    KeyFileAcl {
        owner: sid_from_winsec(&a.owner),
        dacl: a.entries.as_ref().map(|es| {
            es.iter()
                .map(|e| Ace {
                    kind: match e.kind {
                        EntryKind::Allow => AceKind::Allow,
                        EntryKind::Deny => AceKind::Deny,
                        EntryKind::Other(_) => AceKind::Other,
                    },
                    sid: sid_from_winsec(&e.sid),
                    mask: e.mask,
                    inherited: e.inherited,
                })
                .collect()
        }),
    }
}

/// The rule over what `entropa-winsec` read: the file's descriptor and the current user. Any read error, of either, is a refusal.
pub fn decide_winsec(
    read: Result<entropa_winsec::FileAcl, entropa_winsec::ReadError>,
    me: Result<entropa_winsec::SidInfo, entropa_winsec::ReadError>,
) -> Result<(), Refusal> {
    let Ok(me) = me else {
        return Err(Refusal::ApiError);
    };
    decide_read(read.map(|a| acl_from_winsec(&a)), &sid_from_winsec(&me))
}

/// Check a key file on this machine: read its descriptor and the current user through `entropa-winsec`, then apply the rule.
/// Off Windows the read is unsupported, so this always refuses (`ApiError`).
pub fn check_key_file(path: &std::path::Path) -> Result<(), Refusal> {
    decide_winsec(
        entropa_winsec::read_file_acl(path),
        entropa_winsec::current_user(),
    )
}
