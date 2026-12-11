//! The transparency service's identity: ENTROPA_PROBE_KEY unset keeps the documented fresh identity; set, it must be a valid
//! key, or the service refuses to start (it never falls back to a fresh identity, which would change the signer customers
//! check against). Synthetic keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_api::probe_key::identity_from_env;
use entropa_core::pqc::Probe;

#[test]
fn p1_unset_means_a_fresh_identity_as_before() {
    assert!(identity_from_env(None).unwrap().is_none());
}

#[test]
fn p2_a_valid_key_is_used_and_gives_the_same_identity() {
    let hex = "9a".repeat(32);
    let got = identity_from_env(Some(&format!("  {hex}\n")))
        .unwrap()
        .unwrap();
    assert_eq!(
        got.pubkey_hex(),
        Probe::from_signing_key_hex(&hex).unwrap().pubkey_hex()
    );
}

#[test]
fn p3_a_set_but_invalid_key_is_refused_and_the_error_does_not_echo_it() {
    for bad in [
        "",
        "   ",
        "zz",
        "9a9a",
        &"9a".repeat(31),
        &"g1".repeat(32),
        "secret-value-that-must-not-be-echoed",
    ] {
        let e = identity_from_env(Some(bad))
            .err()
            .unwrap_or_else(|| panic!("{bad:?} was accepted"));
        assert!(e.contains("ENTROPA_PROBE_KEY"), "{e}");
        assert!(
            bad.trim().is_empty() || !e.contains(bad.trim()),
            "the error echoes the value: {e}"
        );
    }
}

#[test]
fn p4_the_service_uses_the_rule_and_has_no_fallback_to_a_fresh_identity_when_the_key_is_set() {
    let src = include_str!("../src/bin/transparency_service.rs");
    assert!(
        src.contains("identity_from_env("),
        "the service does not use the rule"
    );
    assert!(
        !src.contains("falling back"),
        "the service still falls back when the key is invalid"
    );
    assert_eq!(
        src.matches("Probe::spawn()").count(),
        1,
        "only the unset case makes a fresh identity"
    );
}

#[test]
fn p5_a_key_that_is_set_but_is_not_text_is_refused_not_taken_as_unset() {
    // std::env::var(..).ok() would turn such a value into "unset" and so into a fresh identity (fail open)
    let src = include_str!("../src/bin/transparency_service.rs");
    assert!(
        !src.contains(r#"std::env::var("ENTROPA_PROBE_KEY")"#),
        "the key is read as text only, dropping a value that is not text"
    );
    assert!(
        src.contains(r#"std::env::var_os("ENTROPA_PROBE_KEY")"#) && src.contains("env_text("),
        "the key is not read through env_text"
    );
}
