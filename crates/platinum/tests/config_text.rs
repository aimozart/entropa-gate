//! A setting that is set but is not valid text is refused, never taken as unset: WITNESS_URLS that cannot be read must not
//! turn into "no witnesses" (the export would then go out unwitnessed without a word). Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

// Unix only: makes a node (its init makes a key file, and key files are refused off Unix) and builds a value from raw bytes
#[cfg(unix)]
#[test]
fn w1_witness_urls_that_are_not_text_make_the_export_fail_instead_of_skipping_witnesses() {
    use std::os::unix::ffi::OsStrExt;
    let exe = env!("CARGO_BIN_EXE_entropa-platinum");
    let d = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cfgtext-w1-{}", std::process::id()));
    assert!(std::process::Command::new(exe)
        .args(["init", d.to_str().unwrap()])
        .status()
        .unwrap()
        .success());
    let o = std::process::Command::new(exe)
        .args(["export-decisions", d.to_str().unwrap()])
        .env(
            "WITNESS_URLS",
            std::ffi::OsStr::from_bytes(b"http://127.0.0.1:9/\xff"),
        )
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        !o.status.success(),
        "the export went on without its witnesses: {err}"
    );
    assert!(err.contains("WITNESS_URLS"), "{err}");
}

/// Off Unix there is no owner-only access check yet, so init refuses with the documented message and no key file exists afterwards
/// (fail closed). It runs only off Unix (the Windows job); on Linux and macOS it is compiled out.
// Runs off Unix: it checks that init refuses there and makes no key
#[cfg(not(unix))]
#[test]
fn off_unix_init_refuses_and_leaves_no_key_file() {
    let d = std::env::temp_dir().join(format!("cfgtext-off-unix-{}", std::process::id()));
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-platinum"))
        .args(["init", d.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!o.status.success(), "init was not refused off Unix");
    let e = String::from_utf8_lossy(&o.stderr);
    assert!(
        e.contains("key files are not supported on this platform yet"),
        "{e}"
    );
    for k in ["decisions.key", "evidence.key", "platinum.key"] {
        assert!(!d.join(k).exists(), "{k} was written off Unix");
    }
}

/// The server reads its settings once, at its start: one that is set and is no text stops it there, by name.
// Unix only: makes a node (its init makes a key file, and key files are refused off Unix) and builds a value from raw bytes
#[cfg(unix)]
#[test]
fn w2_a_setting_of_the_server_that_is_not_text_stops_it_at_its_start() {
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;
    let exe = env!("CARGO_BIN_EXE_entropa-platinum");
    let d = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cfgtext-w2-{}", std::process::id()));
    assert!(std::process::Command::new(exe)
        .args(["init", d.to_str().unwrap()])
        .status()
        .unwrap()
        .success());
    let mut wrong = Vec::new();
    for name in [
        "PLATINUM_LEASE_BUCKET",
        "WITNESS_URLS",
        "ENTROPA_GCP_KMS_KEY",
        "GCP_ACCESS_TOKEN",
        "PORT",
        "BIND",
        "PLATINUM_MAX_READS",
        "PLATINUM_HEADER_TIMEOUT_SECS",
        "PLATINUM_BODY_TIMEOUT_SECS",
        "PLATINUM_MAX_CONNECTIONS",
        "PLATINUM_WRITE_TIMEOUT_SECS",
        "PLATINUM_CONNECTION_MAX_SECS",
    ] {
        let mut server = std::process::Command::new(exe)
            .args(["serve", d.to_str().unwrap()])
            .env("PORT", "0")
            .env(name, std::ffi::OsStr::from_bytes(b"1\xff"))
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let ended = loop {
            match server.try_wait().unwrap() {
                Some(status) => break Some(status),
                None if std::time::Instant::now() > end => break None,
                None => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        };
        if ended.is_none() {
            server.kill().unwrap();
            server.wait().unwrap();
        }
        let mut err = String::new();
        server
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut err)
            .unwrap();
        let refused = ended.is_some_and(|s| !s.success());
        if !refused || !err.contains(&format!("{name} is set but is not valid text")) {
            wrong.push(format!("{name}: ended {ended:?}: {err}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
