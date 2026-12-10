//! Key generation keeps its output: each init writes a fresh 32-byte seed as 64 lower-case hex characters and a newline, and two inits
//! never write the same key.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

// Unix only: makes or loads a key file, and key files are refused off Unix (no owner-only access check there yet)
#[cfg(unix)]
#[test]
fn two_inits_write_two_different_keys_in_the_same_format() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    entropa_gate::keys::init(&a.path().join("node")).unwrap();
    entropa_gate::keys::init(&b.path().join("node")).unwrap();
    let ka = std::fs::read_to_string(a.path().join("node/platinum.key")).unwrap();
    let kb = std::fs::read_to_string(b.path().join("node/platinum.key")).unwrap();
    for k in [&ka, &kb] {
        assert_eq!(k.len(), 65, "64 hex characters and a newline");
        assert!(k.ends_with('\n'));
        assert!(k[..64]
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
    }
    assert_ne!(ka, kb, "two inits gave the same key");
}
