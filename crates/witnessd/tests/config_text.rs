//! Settings that choose the signer or where state lives are read as raw bytes: a value that is set but is not valid text must
//! not silently select the other signer (a key file instead of KMS) or the other store (a local directory instead of S3).
//! These paths are built with the `aws` feature only, so this is a source check.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[test]
fn c1_the_kms_and_s3_selections_do_not_read_their_variables_as_text_only() {
    let src = include_str!("../src/main.rs");
    assert!(
        !src.contains(r#"std::env::var("ENTROPA_KMS_KEY_ID").is_ok()"#),
        "a non-text ENTROPA_KMS_KEY_ID selects the key file"
    );
    assert!(
        !src.contains(r#"if let Ok(bucket) = std::env::var("WITNESS_S3_BUCKET")"#),
        "a non-text WITNESS_S3_BUCKET selects the local store"
    );
    assert!(
        src.contains(r#"std::env::var_os("ENTROPA_KMS_KEY_ID")"#),
        "ENTROPA_KMS_KEY_ID is not read as raw bytes"
    );
    assert!(
        src.contains(r#""WITNESS_S3_BUCKET""#) && src.contains("env_text("),
        "WITNESS_S3_BUCKET does not go through env_text"
    );
}
