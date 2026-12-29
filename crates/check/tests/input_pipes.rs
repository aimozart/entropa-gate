//! A file option that names a named pipe is refused at once: opening a pipe nobody writes to waits for ever.
#![cfg_attr(unix, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::time::{Duration, Instant};

/// Whether the program is still waiting after five seconds; it is then stopped. One that ends must have failed.
#[cfg(unix)]
fn waits(command: &mut Command) -> bool {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(!status.success(), "a named pipe was accepted");
            return false;
        }
        if Instant::now() > end {
            child.kill().unwrap();
            child.wait().unwrap();
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

// Unix only: makes a named pipe
#[cfg(unix)]
#[test]
fn a_named_pipe_given_as_an_input_file_is_refused_and_not_waited_on() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let t = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("pipes-check-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&t).unwrap();
    let path = |n: &str| t.join(n).to_str().unwrap().to_string();
    let pipe = path("pipe");
    assert!(Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .unwrap()
        .success());
    let (file, forecast, key, out) = (path("set"), path("forecast"), path("key"), path("out"));
    let set = r#"{"schema":"entropa-sealed-v1","cases":[{"id":"c1","class":"plain","input":{"text":"hello"},"expect":"allow"}]}"#;
    let sha = entropa_check::sha256_hex(set.as_bytes());
    std::fs::write(&file, set).unwrap();
    std::fs::write(
        &forecast,
        r#"{"schema":"entropa-forecast-v1","stage":"T1","written":"2026-11-18","metrics":[{"name":"failed_rate","low":0.0,"central":0.2,"high":0.3}]}"#,
    )
    .unwrap();
    std::fs::write(&key, "7a".repeat(32)).unwrap();
    let mode = |p: &str, m| {
        let mode = std::os::unix::fs::PermissionsExt::from_mode(m);
        std::fs::set_permissions(p, mode).unwrap();
    };
    mode(&key, 0o600);
    let target = path("target");
    std::fs::write(&target, "#!/bin/sh\necho allow\n").unwrap();
    mode(&target, 0o755);
    let sealed = |more: &[&str]| -> Vec<String> {
        ["sealed", "--sha", &sha, "--out", &out, "--target", &target]
            .iter()
            .chain(more)
            .map(ToString::to_string)
            .collect()
    };
    // every file is a good one but the one named, which is the pipe
    let make = |piped: &str| -> Vec<String> {
        let mut c: Vec<String> = ["prereg", "make", "--stage", "T1", "--out", &out]
            .map(String::from)
            .to_vec();
        for (name, good) in [
            ("--file", &file),
            ("--forecast", &forecast),
            ("--runner", &target),
            ("--target", &target),
            ("--key", &key),
        ] {
            c.push(name.into());
            c.push(if name == piped {
                pipe.clone()
            } else {
                good.clone()
            });
        }
        c
    };
    let cases = [
        sealed(&["--file", &pipe, "--no-prereg"]),
        sealed(&["--file", &file, "--no-prereg", "--runner", &pipe]),
        sealed(&["--file", &file, "--no-prereg", "--forecast", &pipe]),
        sealed(&[
            "--file",
            &file,
            "--forecast",
            &forecast,
            "--prereg",
            &pipe,
            "--prereg-pubkey",
            "00",
        ]),
        make("--file"),
        make("--forecast"),
        make("--runner"),
        make("--target"),
        make("--key"),
        ["prereg", "verify", "--prereg", &pipe, "--pubkey", "00"]
            .map(String::from)
            .to_vec(),
    ];
    let waiting: Vec<String> = cases
        .iter()
        .filter(|c| waits(Command::new(env!("CARGO_BIN_EXE_entropa-check")).args(c.iter())))
        .map(|c| c.join(" ").replace(t.to_str().unwrap(), ""))
        .collect();
    assert!(waiting.is_empty(), "waited on the pipe: {waiting:#?}");
}
