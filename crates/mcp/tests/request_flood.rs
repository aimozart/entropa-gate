//! A client that sends requests faster than it reads answers is slowed down: every request is answered and the server's
//! memory does not grow with the number waiting. Linux only: the peak is read from /proc.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

const REQUESTS: usize = 20_000;
/// The largest resident memory the server may reach (kB). Idle it uses under 10,000.
const PEAK_KB: u64 = 100_000;

#[test]
fn rf1_a_flood_of_requests_is_all_answered_in_bounded_memory() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_entropa-mcp"))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || {
        let init = r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#;
        writeln!(input, "{init}").unwrap();
        writeln!(
            input,
            r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
        )
        .unwrap();
        for id in 1..=REQUESTS {
            writeln!(
                input,
                r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/list"}}"#
            )
            .unwrap();
        }
        input
    });
    let mut answers = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut seen = vec![false; REQUESTS + 1];
    for n in 0..=REQUESTS {
        let line = answers
            .next()
            .unwrap_or_else(|| panic!("only {n} answers"))
            .unwrap();
        let answer: serde_json::Value = serde_json::from_str(&line).unwrap();
        // the handshake is answered under id 0
        let id = usize::try_from(answer["id"].as_u64().unwrap()).unwrap();
        assert!(
            !std::mem::replace(&mut seen[id], true),
            "answered twice: {id}"
        );
    }
    // the server is still running: its input is open
    let status = std::fs::read_to_string(format!("/proc/{}/status", child.id())).unwrap();
    let peak: u64 = status
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.trim().strip_suffix("kB"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap();
    drop(writer.join().unwrap());
    child.wait().unwrap();
    assert!(peak < PEAK_KB, "peak memory {peak} kB");
}
