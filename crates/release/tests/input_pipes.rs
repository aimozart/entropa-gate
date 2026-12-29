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
        .join(format!("pipes-release-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&t).unwrap();
    let path = |n: &str| t.join(n).to_str().unwrap().to_string();
    let pipe = path("pipe");
    assert!(Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .unwrap()
        .success());
    let (plain, dir, out) = (path("plain"), path("dir"), path("out"));
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(&plain, "{}").unwrap();
    let key = path("key");
    std::fs::write(&key, "7a".repeat(32)).unwrap();
    let private = std::os::unix::fs::PermissionsExt::from_mode(0o600);
    std::fs::set_permissions(&key, private).unwrap();
    // a release directory holds at least one file
    std::fs::write(t.join("dir").join("program"), "x").unwrap();
    let cases: [&[&str]; 4] = [
        &[
            "sbom",
            "--lock",
            &pipe,
            "--product",
            "p",
            "--version",
            "1",
            "--out",
            &out,
        ],
        &[
            "sign",
            "--dir",
            &dir,
            "--product",
            "p",
            "--version",
            "1",
            "--sbom",
            &pipe,
            "--key",
            &key,
            "--out",
            &out,
        ],
        &[
            "sign",
            "--dir",
            &dir,
            "--product",
            "p",
            "--version",
            "1",
            "--sbom",
            &plain,
            "--key",
            &pipe,
            "--out",
            &out,
        ],
        &[
            "verify",
            "--dir",
            &dir,
            "--manifest",
            &pipe,
            "--pubkey",
            "00",
        ],
    ];
    let waiting: Vec<String> = cases
        .iter()
        .filter(|c| waits(Command::new(env!("CARGO_BIN_EXE_entropa-release")).args(c.iter())))
        .map(|c| c.join(" ").replace(t.to_str().unwrap(), ""))
        .collect();
    assert!(waiting.is_empty(), "waited on the pipe: {waiting:#?}");
}
