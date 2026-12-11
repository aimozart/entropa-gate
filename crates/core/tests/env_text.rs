//! An environment value as text: unset is None, valid text is used, and a value that is set but is not valid text is
//! refused (never treated as unset, which would let a setting silently fall back to its default). Errors name the variable,
//! never the value.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::env_text::env_text;
use std::ffi::OsStr;

#[test]
fn unset_is_none_and_text_is_used() {
    assert_eq!(env_text("SOME_VAR", None), Ok(None));
    assert_eq!(
        env_text("SOME_VAR", Some(OsStr::new("secret-volume"))),
        Ok(Some("secret-volume"))
    );
    assert_eq!(env_text("SOME_VAR", Some(OsStr::new(""))), Ok(Some("")));
}

// Unix only: builds a value that is not valid text from raw bytes (the off-Unix case is the test below)
#[cfg(unix)]
#[test]
fn a_value_that_is_not_text_is_refused_naming_the_variable_on_unix() {
    use std::os::unix::ffi::OsStrExt;
    let e = env_text("SOME_VAR", Some(OsStr::from_bytes(b"ab\xffcd"))).unwrap_err();
    assert!(
        e.contains("SOME_VAR") && e.contains("not valid text"),
        "{e}"
    );
    assert!(
        !e.contains("ab") && !e.contains("cd"),
        "the error echoes the value: {e}"
    );
}

/// On Windows a value with an unpaired surrogate is not valid text (the Windows job runs this; elsewhere it is compiled out).
// Runs off Unix: builds a value that is not valid text from UTF-16 units, as Windows stores it
#[cfg(windows)]
#[test]
fn a_value_that_is_not_text_is_refused_naming_the_variable_on_windows() {
    use std::os::windows::ffi::OsStringExt;
    let v = std::ffi::OsString::from_wide(&[0x61, 0xD800, 0x62]);
    let e = env_text("SOME_VAR", Some(&v)).unwrap_err();
    assert!(
        e.contains("SOME_VAR") && e.contains("not valid text"),
        "{e}"
    );
}
