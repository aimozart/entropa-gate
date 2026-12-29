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
        .join(format!("pipes-standards-{}-{nanos}", std::process::id()));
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
    let cases: [&[&str]; 3] = [
        &["seal", "--spec", &pipe, "--sources", &dir, "--store", &out],
        &[
            "cites-check",
            "--citations",
            &plain,
            "--repo",
            &dir,
            "--manifest",
            &pipe,
        ],
        &[
            "cites-check",
            "--citations",
            &pipe,
            "--repo",
            &dir,
            "--manifest",
            &plain,
        ],
    ];
    let waiting: Vec<String> = cases
        .iter()
        .filter(|c| waits(Command::new(env!("CARGO_BIN_EXE_entropa-standards")).args(c.iter())))
        .map(|c| c.join(" ").replace(t.to_str().unwrap(), ""))
        .collect();
    assert!(waiting.is_empty(), "waited on the pipe: {waiting:#?}");
}

// Unix only: makes a named pipe
#[cfg(unix)]
#[test]
fn a_named_pipe_given_as_a_held_out_file_is_refused_and_not_waited_on() {
    let t = tempfile::tempdir().unwrap();
    let pipe = t.path().join("pipe");
    assert!(Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .unwrap()
        .success());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(entropa_standards::r2eval::load_heldout(&pipe, &"00".repeat(32)).is_err());
    });
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(5)),
        Ok(true),
        "a named pipe was waited on or read"
    );
}
