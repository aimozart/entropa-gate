//! The closed mappings from the system's numbers to plain values. These run on every platform.
use entropa_winsec::{
    entry_kind_of, error_of, inherited_of, sid_kind_from_lookup, sid_kind_of, EntryKind, ReadError,
    SidKind,
};

#[test]
fn r1_sid_name_use_maps_to_a_closed_kind() {
    assert_eq!(sid_kind_of(1), SidKind::User);
    assert_eq!(sid_kind_of(2), SidKind::Group);
    assert_eq!(sid_kind_of(4), SidKind::Alias);
    assert_eq!(sid_kind_of(5), SidKind::WellKnownGroup);
    // domain, deleted account, invalid, unknown, computer, label, logon session, and anything else: unknown, raw value kept
    for v in [0u32, 3, 6, 7, 8, 9, 10, 11, 12, 255, u32::MAX] {
        assert_eq!(sid_kind_of(v), SidKind::Unknown(v), "{v}");
    }
}

#[test]
fn r2_entry_type_maps_to_a_closed_kind() {
    assert_eq!(entry_kind_of(0), EntryKind::Allow);
    assert_eq!(entry_kind_of(1), EntryKind::Deny);
    // audit, alarm, compound, object, callback, mandatory label and every other byte: other, raw kept
    for t in 2u8..=255 {
        assert_eq!(entry_kind_of(t), EntryKind::Other(t), "{t}");
    }
}

#[test]
fn r3_inherited_is_the_0x10_flag_only() {
    for f in 0u8..=255 {
        assert_eq!(inherited_of(f), f & 0x10 != 0, "{f:#x}");
    }
}

#[test]
fn r4_error_codes_map_to_a_closed_error_without_text() {
    assert_eq!(error_of(2), ReadError::NotFound);
    assert_eq!(error_of(3), ReadError::NotFound);
    assert_eq!(error_of(5), ReadError::AccessDenied);
    assert_eq!(error_of(1332), ReadError::Other(1332));
    assert_eq!(error_of(87), ReadError::Other(87));
    assert_eq!(error_of(0), ReadError::Other(0));
}

#[test]
fn r5_a_sid_no_account_maps_to_is_unknown_kind_other_lookup_errors_fail() {
    assert_eq!(sid_kind_from_lookup(Ok(1)), Ok(SidKind::User));
    assert_eq!(sid_kind_from_lookup(Ok(8)), Ok(SidKind::Unknown(8)));
    assert_eq!(sid_kind_from_lookup(Err(1332)), Ok(SidKind::Unknown(0)));
    assert_eq!(sid_kind_from_lookup(Err(5)), Err(ReadError::AccessDenied));
    assert_eq!(sid_kind_from_lookup(Err(122)), Err(ReadError::Other(122)));
}

#[cfg(not(windows))]
#[test]
fn r6_off_windows_nothing_is_read() {
    assert_eq!(
        entropa_winsec::read_file_acl(std::path::Path::new("Cargo.toml")),
        Err(ReadError::Unsupported)
    );
    assert_eq!(entropa_winsec::current_user(), Err(ReadError::Unsupported));
}
