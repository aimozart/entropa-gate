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

#[test]
fn c2_the_witness_key_file_is_opened_once_checked_and_read_from_the_same_handle() {
    let src = include_str!("../src/main.rs");
    assert!(
        src.contains("read_checked("),
        "the witness does not load its key through read_checked"
    );
    assert!(
        !src.contains("std::fs::read_to_string(&key_file)"),
        "the witness reads its key again by path after the check"
    );
    assert!(
        !src.contains("std::fs::metadata(&key_file)"),
        "the witness checks its key file by path"
    );
}

/// Every name the witness reads from its environment, from its sources up to their unit tests.
fn names_read() -> std::collections::BTreeSet<String> {
    let sources = [
        include_str!("../src/main.rs"),
        include_str!("../src/lib.rs"),
        include_str!("../src/s3.rs"),
    ];
    let mut names = std::collections::BTreeSet::new();
    for src in sources {
        let src = src.split("#[cfg(test)]\nmod").next().unwrap();
        for call in ["var(\"", "var_os(\"", "num(\""] {
            for rest in src.split(call).skip(1) {
                names.insert(rest.split('"').next().unwrap().to_string());
            }
        }
    }
    names
}

// Unix only: builds a value from raw bytes
#[cfg(unix)]
#[test]
fn c3_a_setting_that_is_set_and_is_no_text_stops_the_witness_at_its_start() {
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    let d = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("witness-settings-{}", std::process::id()));
    std::fs::create_dir_all(d.join("state")).unwrap();
    let key = d.join("seed");
    std::fs::write(&key, "9a".repeat(32)).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    // read through the client of the managed key, which is given a lookup and no name
    let mut names = names_read();
    names.insert("AWS_REGION".to_string());
    assert!(names.len() >= 18, "{names:?}");
    let log = entropa_core::Probe::from_signing_key_hex(&"7c".repeat(32)).unwrap();
    let logs = format!(r#"[{{"pubkey_hex":"{}"}}]"#, log.pubkey_hex());
    let start = |name: Option<&String>| {
        // an address that is not read must not be replaced by a public one here: without a log nothing is bound
        let logs = if name.is_some_and(|n| n == "BIND") {
            "[]"
        } else {
            &logs
        };
        let mut w = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-witnessd"));
        w.env("WITNESS_KEY_FILE", &key)
            .env("WITNESS_LOGS", logs)
            .env("WITNESS_STATE_DIR", d.join("state"))
            .env("BIND", "127.0.0.1")
            .env("PORT", "0");
        if let Some(name) = name {
            w.env(name, std::ffi::OsStr::from_bytes(b"1\xff"));
        }
        let mut w = w.stderr(std::process::Stdio::piped()).spawn().unwrap();
        let end = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let ended = loop {
            match w.try_wait().unwrap() {
                Some(status) => break Some(status),
                None if std::time::Instant::now() > end => break None,
                None => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        };
        if ended.is_none() {
            w.kill().unwrap();
            w.wait().unwrap();
        }
        let mut err = String::new();
        w.stderr.take().unwrap().read_to_string(&mut err).unwrap();
        (ended.map(|s| s.success()), err)
    };
    // with every setting readable it starts and stays
    assert_eq!(start(None).0, None);
    let mut wrong = Vec::new();
    std::thread::scope(|s| {
        let all: Vec<_> = names
            .iter()
            .map(|n| (n, s.spawn(|| start(Some(n)))))
            .collect();
        for (name, t) in all {
            let (ended, err) = t.join().unwrap();
            let said = err.contains(&format!("{name} is set but is not valid text"));
            if ended != Some(false) || !said {
                wrong.push(format!("{name}: ended {ended:?}: {err}"));
            }
        }
    });
    assert!(wrong.is_empty(), "{wrong:#?}");
}
