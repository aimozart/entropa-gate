//! The witness key file: refused when group or others can read it, unless WITNESS_KEY_MOUNT=secret-volume says it comes from
//! a platform secret volume (whose file mode the platform sets); that setting is logged at start. Off Unix key files are
//! refused. Synthetic key only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_witnessd::{key_file_allowed, key_mount, KeyMount};

const NOT_SUPPORTED: &str =
    "key files are not supported on this platform yet (no owner-only access check)";

#[test]
fn k1_the_mount_setting_is_unset_or_exactly_secret_volume() {
    assert_eq!(key_mount(None), Ok(KeyMount::Strict));
    assert_eq!(key_mount(Some("secret-volume")), Ok(KeyMount::SecretVolume));
    for bad in ["", "Secret-Volume", "secret-volume ", "yes", "1", "strict"] {
        let e = key_mount(Some(bad)).unwrap_err();
        assert!(e.contains("WITNESS_KEY_MOUNT"), "{bad:?}: {e}");
    }
}

#[test]
fn k2_on_unix_a_readable_key_is_refused_unless_it_is_a_secret_volume_which_is_logged() {
    assert_eq!(key_file_allowed(true, true, KeyMount::Strict), Ok(None));
    let e = key_file_allowed(false, true, KeyMount::Strict).unwrap_err();
    assert!(
        e.contains("group or others") && e.contains("WITNESS_KEY_MOUNT=secret-volume"),
        "{e}"
    );
    for private in [false, true] {
        let line = key_file_allowed(private, true, KeyMount::SecretVolume)
            .unwrap()
            .expect("the setting is logged");
        assert!(
            line.contains("WITNESS_KEY_MOUNT=secret-volume") && line.contains("not checked"),
            "{line}"
        );
    }
}

#[test]
fn k3_off_unix_every_key_file_is_refused_whatever_the_setting() {
    for private in [false, true] {
        for m in [KeyMount::Strict, KeyMount::SecretVolume] {
            assert_eq!(
                key_file_allowed(private, false, m),
                Err(NOT_SUPPORTED.to_string())
            );
        }
    }
}

#[cfg(unix)]
fn run(mode: u32, mount: Option<&str>, tag: &str) -> (i32, String) {
    use std::os::unix::fs::PermissionsExt;
    let d = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("wkey-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let k = d.join("seed");
    std::fs::write(&k, "9a".repeat(32)).unwrap();
    std::fs::set_permissions(&k, std::fs::Permissions::from_mode(mode)).unwrap();
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-witnessd"));
    c.env_clear().env("WITNESS_KEY_FILE", &k);
    if let Some(m) = mount {
        c.env("WITNESS_KEY_MOUNT", m);
    }
    let o = c.output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

// Unix only: writes key files with Unix permission bits (0644, 0600)
#[cfg(unix)]
#[test]
fn b1_the_binary_refuses_a_readable_key_file_by_default() {
    let (code, err) = run(0o644, None, "b1");
    assert_eq!(code, 1);
    assert!(err.contains("group or others"), "{err}");
    assert!(
        !err.contains("WITNESS_LOGS"),
        "it went on past the key: {err}"
    );
}

// Unix only: writes key files with Unix permission bits (0644, 0600)
#[cfg(unix)]
#[test]
fn b2_with_the_secret_volume_setting_the_binary_logs_one_line_and_goes_on() {
    let (_, err) = run(0o644, Some("secret-volume"), "b2");
    assert_eq!(
        err.matches("WITNESS_KEY_MOUNT=secret-volume").count(),
        1,
        "{err}"
    );
    assert!(err.contains("not checked"), "{err}");
    assert!(err.contains("WITNESS_LOGS"), "it stopped at the key: {err}");
}

// Unix only: writes key files with Unix permission bits (0644, 0600)
#[cfg(unix)]
#[test]
fn b3_any_other_value_of_the_setting_refuses() {
    let (code, err) = run(0o644, Some("yes"), "b3");
    assert_eq!(code, 1);
    assert!(err.contains("WITNESS_KEY_MOUNT"), "{err}");
    assert!(!err.contains("WITNESS_LOGS"), "{err}");
}

// Unix only: writes key files with Unix permission bits (0644, 0600)
#[cfg(unix)]
#[test]
fn b4_an_owner_only_key_file_is_taken_as_before_without_a_log_line() {
    let (_, err) = run(0o600, None, "b4");
    assert!(err.contains("WITNESS_LOGS"), "{err}");
    assert!(!err.contains("WITNESS_KEY_MOUNT"), "{err}");
}

/// Off Unix the binary refuses a key file, even with the setting (the Windows job runs this; on Linux it is compiled out).
// Runs off Unix: it checks that the witness refuses a key file there
#[cfg(not(unix))]
#[test]
fn off_unix_the_binary_refuses_a_key_file_even_as_a_secret_volume() {
    let d = std::env::temp_dir().join(format!("wkey-off-unix-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let k = d.join("seed");
    std::fs::write(&k, "9a".repeat(32)).unwrap();
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-witnessd"))
        .env("WITNESS_KEY_FILE", &k)
        .env("WITNESS_KEY_MOUNT", "secret-volume")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains(NOT_SUPPORTED));
}

// Unix only: writes a key file with Unix permission bits and builds a setting that is not text from raw bytes
#[cfg(unix)]
#[test]
fn b5_a_mount_setting_that_is_not_text_refuses_like_any_other_value() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    let d = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("wkey-b5-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let k = d.join("seed");
    std::fs::write(&k, "9a".repeat(32)).unwrap();
    std::fs::set_permissions(&k, std::fs::Permissions::from_mode(0o600)).unwrap();
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-witnessd"))
        .env_clear()
        .env("WITNESS_KEY_FILE", &k)
        .env(
            "WITNESS_KEY_MOUNT",
            std::ffi::OsStr::from_bytes(b"secret-volume\xff"),
        )
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(err.contains("WITNESS_KEY_MOUNT"), "{err}");
    assert!(
        !err.contains("WITNESS_LOGS"),
        "it went on past the key: {err}"
    );
}
