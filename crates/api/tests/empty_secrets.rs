//! A secret that is set but empty or blank counts as not configured, everywhere: an empty key would let anyone sign a
//! session or match an empty credential.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_api::dashboard::auth::{sign_session, verify_session};
use entropa_api::secret::usable_secret;

#[test]
fn e1_an_empty_or_blank_secret_is_not_usable_and_a_real_one_is_kept_as_is() {
    for blank in ["", " ", "\t", "   \n"] {
        assert_eq!(usable_secret(Some(blank.to_string())), None, "{blank:?}");
    }
    assert_eq!(usable_secret(None), None);
    assert_eq!(
        usable_secret(Some(" s3cret ".to_string())).as_deref(),
        Some(" s3cret ")
    );
}

#[test]
fn e2_a_dashboard_session_signed_with_an_empty_or_blank_secret_never_verifies() {
    for blank in ["", "  "] {
        let t = sign_session("acme", u64::MAX, blank);
        assert_eq!(verify_session(&t, blank, 0), None, "{blank:?}");
    }
    // a real secret still works
    let t = sign_session("acme", u64::MAX, "real-secret");
    assert_eq!(
        verify_session(&t, "real-secret", 0).as_deref(),
        Some("acme")
    );
}

#[test]
fn e3_every_secret_read_from_the_environment_goes_through_usable_secret() {
    for (file, src) in [
        ("admin/auth.rs", include_str!("../src/admin/auth.rs")),
        (
            "admin/handlers.rs",
            include_str!("../src/admin/handlers.rs"),
        ),
        (
            "dashboard/handlers.rs",
            include_str!("../src/dashboard/handlers.rs"),
        ),
        (
            "transparency_proto/push.rs",
            include_str!("../src/transparency_proto/push.rs"),
        ),
    ] {
        assert!(
            src.contains("usable_secret("),
            "{file} reads a secret without the empty check"
        );
    }
}
