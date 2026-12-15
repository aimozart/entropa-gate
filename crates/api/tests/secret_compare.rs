//! Secrets are compared in constant time (no early exit at the first differing byte, which would let a caller find a secret
//! byte by byte from response times). Timing is not measured in CI; the source check pins that every secret comparison goes
//! through the one compare.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_api::secret::secret_eq;

#[test]
fn s1_the_compare_is_exact() {
    assert!(secret_eq(b"correct horse", b"correct horse"));
    assert!(!secret_eq(b"correct horse", b"correct hors"));
    assert!(!secret_eq(b"correct horse", b"correct horsf"));
    assert!(!secret_eq(b"a", b""));
    assert!(!secret_eq(b"", b"a"));
}

#[test]
fn s2_every_secret_comparison_goes_through_the_constant_time_compare() {
    for (file, src, plain) in [
        (
            "admin/auth.rs",
            include_str!("../src/admin/auth.rs"),
            vec!["token == secret", "v == secret"],
        ),
        (
            "admin/handlers.rs",
            include_str!("../src/admin/handlers.rs"),
            vec!["body.secret != configured"],
        ),
        (
            "dashboard/auth.rs",
            include_str!("../src/dashboard/auth.rs"),
            vec!["expected_mac != received_mac"],
        ),
        (
            "transparency_proto/push.rs",
            include_str!("../src/transparency_proto/push.rs"),
            vec!["provided == e"],
        ),
    ] {
        for p in plain {
            assert!(!src.contains(p), "{file} still compares with {p:?}");
        }
        assert!(
            src.contains("secret_eq("),
            "{file} does not use the constant-time compare"
        );
    }
}
