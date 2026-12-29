//! A file option that names a named pipe is refused at once: opening a pipe nobody writes to waits for ever.
#![cfg_attr(unix, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
fn gate(args: &[&str]) -> Option<(i32, String)> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_entropa-gate"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let end = Instant::now() + Duration::from_secs(5);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > end {
            child.kill().unwrap();
            child.wait().unwrap();
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output().unwrap();
    Some((
        out.status.code().unwrap(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

// Unix only: loads the node key, and makes a named pipe
#[cfg(unix)]
#[test]
fn ip1_a_named_pipe_given_as_an_input_file_is_refused_and_not_waited_on() {
    let t = tempfile::tempdir().unwrap();
    let path = |n: &str| t.path().join(n).to_str().unwrap().to_string();
    let (node, pipe, site, key) = (path("node"), path("pipe"), path("site"), path("key"));
    assert_eq!(gate(&["init", "--dir", &node]).unwrap().0, 0);
    assert!(Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .unwrap()
        .success());
    std::fs::write(&key, "00").unwrap();
    let cases: [&[&str]; 9] = [
        &["status", "--dir", &node, "--config", &pipe],
        &[
            "explorer", "--dir", &node, "--config", &pipe, "--out", &site,
        ],
        &["licence", "check", "--file", &pipe, "--pubkey-file", &key],
        &["work", "revocations", "--dir", &node, "--file", &pipe],
        &["work", "directory", "--dir", &node, "--file", &pipe],
        &["licence", "check", "--pubkey-file", &pipe, "--file", &key],
        &["work", "record", "--dir", &node, "--token", &pipe],
        &[
            "work",
            "configure",
            "--dir",
            &node,
            "--audience",
            "a",
            "--issuer",
            &pipe,
        ],
        &["check", "--dir", &node, "--anchor", &pipe],
    ];
    let wrong: Vec<String> = cases
        .iter()
        .filter_map(|c| match gate(c) {
            None => Some(format!("{}: waited on the pipe", c.join(" "))),
            Some((1, e)) if e.contains("not a regular file") => None,
            // this command answers every unreadable anchor with one fixed sentence
            Some((code, e)) if c[0] == "check" && code != 0 && e.contains("cannot be read") => None,
            Some(other) => Some(format!("{}: {other:?}", c[..2].join(" "))),
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}
