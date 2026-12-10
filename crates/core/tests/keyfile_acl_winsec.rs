//! The Windows key-file rule over what entropa-winsec reads, mapped into the rule's model. Runs on every platform (plain data only).
use entropa_core::keyfile_acl::{
    acl_from_winsec, check_key_file, decide_winsec, sid_from_winsec, AceKind, Refusal, SidType,
    SYSTEM_SID,
};
use entropa_winsec::{Entry, EntryKind, FileAcl, ReadError, SidInfo, SidKind};

const ME: &str = "S-1-5-21-1-2-3-1001";
fn sid(text: &str, kind: SidKind) -> SidInfo {
    SidInfo {
        text: text.into(),
        kind,
    }
}
fn me() -> SidInfo {
    sid(ME, SidKind::User)
}
fn allow(s: SidInfo) -> Entry {
    Entry {
        kind: EntryKind::Allow,
        sid: s,
        mask: 0x1f01ff,
        inherited: false,
    }
}
fn good() -> FileAcl {
    FileAcl {
        owner: me(),
        entries: Some(vec![
            allow(me()),
            allow(sid(SYSTEM_SID, SidKind::WellKnownGroup)),
        ]),
    }
}

#[test]
fn m1_kinds_map_onto_the_rule_model() {
    for (k, t) in [
        (SidKind::User, SidType::User),
        (SidKind::Group, SidType::Group),
        (SidKind::Alias, SidType::Alias),
        (SidKind::WellKnownGroup, SidType::WellKnownGroup),
        (SidKind::Unknown(0), SidType::Unknown),
        (SidKind::Unknown(9), SidType::Unknown),
    ] {
        let s = sid_from_winsec(&sid("S-1-5-32-544", k));
        assert_eq!((s.text.as_str(), s.kind), ("S-1-5-32-544", t));
    }
    let mut a = good();
    a.entries = Some(vec![
        allow(me()),
        Entry {
            kind: EntryKind::Deny,
            sid: sid("S-1-1-0", SidKind::WellKnownGroup),
            mask: 1,
            inherited: true,
        },
        Entry {
            kind: EntryKind::Other(5),
            sid: sid("", SidKind::Unknown(0)),
            mask: 0,
            inherited: false,
        },
    ]);
    let m = acl_from_winsec(&a);
    assert_eq!(m.owner.text, ME);
    let d = m.dacl.expect("list");
    assert_eq!(d.len(), 3);
    assert_eq!(d[0].kind, AceKind::Allow);
    assert_eq!(
        (d[1].kind, d[1].mask, d[1].inherited),
        (AceKind::Deny, 1, true)
    );
    assert_eq!(d[2].kind, AceKind::Other);
    // a NULL list stays NULL
    let mut n = good();
    n.entries = None;
    assert_eq!(acl_from_winsec(&n).dacl, None);
}

#[test]
fn m2_the_rule_decides_over_the_read() {
    assert_eq!(decide_winsec(Ok(good()), Ok(me())), Ok(()));
    let mut a = good();
    a.entries
        .as_mut()
        .expect("list")
        .push(allow(sid("S-1-5-32-544", SidKind::Alias)));
    assert_eq!(
        decide_winsec(Ok(a), Ok(me())),
        Err(Refusal::OtherPrincipal("S-1-5-32-544".into()))
    );
    let mut n = good();
    n.entries = None;
    assert_eq!(decide_winsec(Ok(n), Ok(me())), Err(Refusal::NullDacl));
    let mut o = good();
    o.owner = sid("S-1-5-21-1-2-3-1002", SidKind::User);
    assert_eq!(
        decide_winsec(Ok(o), Ok(me())),
        Err(Refusal::OwnerNotCurrentUser)
    );
    let mut u = good();
    u.entries
        .as_mut()
        .expect("list")
        .push(allow(sid("S-1-5-21-9", SidKind::Unknown(0))));
    assert_eq!(decide_winsec(Ok(u), Ok(me())), Err(Refusal::UnknownSidType));
}

#[test]
fn m3_any_read_error_is_a_refusal() {
    for e in [
        ReadError::NotFound,
        ReadError::AccessDenied,
        ReadError::NoOwner,
        ReadError::Malformed,
        ReadError::TokenUnavailable,
        ReadError::Unsupported,
        ReadError::Other(1),
    ] {
        assert_eq!(
            decide_winsec(Err(e), Ok(me())),
            Err(Refusal::ApiError),
            "{e:?}"
        );
        assert_eq!(
            decide_winsec(Ok(good()), Err(e)),
            Err(Refusal::ApiError),
            "{e:?}"
        );
    }
}

#[cfg(not(windows))]
#[test]
fn m4_off_windows_a_key_file_is_always_refused() {
    assert_eq!(
        check_key_file(std::path::Path::new("Cargo.toml")),
        Err(Refusal::ApiError)
    );
}
