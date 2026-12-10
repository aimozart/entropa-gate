//! An access entry must hold the whole SID it names before the SID is read. Pure arithmetic, runs on every platform.
use entropa_winsec::{ace_holds_sid, sid_len_from_header};

#[test]
fn h1_sid_length_from_the_header() {
    assert_eq!(sid_len_from_header(0), 8);
    assert_eq!(sid_len_from_header(1), 12);
    assert_eq!(sid_len_from_header(5), 28);
    assert_eq!(sid_len_from_header(15), 68);
    assert_eq!(sid_len_from_header(255), 8 + 4 * 255);
}

#[test]
fn h2_the_entry_must_hold_the_whole_sid() {
    // an allow entry: 4-byte header, 4-byte mask, SID from offset 8; a user SID with 5 sub-authorities is 28 bytes
    assert!(ace_holds_sid(36, 8, 28), "exact fit");
    assert!(ace_holds_sid(40, 8, 28), "room to spare");
    assert!(!ace_holds_sid(35, 8, 28), "one byte short");
    assert!(!ace_holds_sid(12, 8, 28), "only the fixed part");
    assert!(!ace_holds_sid(0, 8, 28), "empty entry");
    assert!(!ace_holds_sid(36, 8, 0), "zero-length SID");
    assert!(!ace_holds_sid(u16::MAX, usize::MAX, 28), "offset overflow");
    assert!(
        !ace_holds_sid(u16::MAX, 8, u32::MAX),
        "length past any entry"
    );
    assert!(
        ace_holds_sid(u16::MAX, 8, u32::from(u16::MAX) - 8),
        "the largest entry, exact fit"
    );
}

#[test]
fn h3_the_named_error_codes_are_the_systems() {
    assert_eq!(entropa_winsec::ERROR_NONE_MAPPED, 1332);
    assert_eq!(entropa_winsec::ERROR_INSUFFICIENT_BUFFER, 122);
}
