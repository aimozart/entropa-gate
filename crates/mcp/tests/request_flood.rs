//! A client that sends requests faster than it reads answers is slowed down: every request is answered and the server's
//! memory does not grow with the number waiting. Linux only: the peak is read from /proc.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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

const INIT: &str = r#"{"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#;

/// Send `lines` after the handshake and read answers until `done` says so, or nothing comes for 10 s, or 60 s pass.
fn answers_to(lines: Vec<String>, mut done: impl FnMut(&serde_json::Value) -> bool) -> bool {
    let mut child = Command::new(env!("CARGO_BIN_EXE_entropa-mcp"))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    std::thread::spawn(move || {
        let _ = writeln!(input, "{INIT}");
        let _ = writeln!(
            input,
            r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
        );
        for line in lines {
            let _ = writeln!(input, "{line}");
        }
        std::thread::sleep(Duration::from_secs(70));
    });
    let out = BufReader::new(child.stdout.take().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        out.lines()
            .map_while(Result::ok)
            .try_for_each(|l| tx.send(l))
    });
    let start = Instant::now();
    let mut finished = false;
    while !finished && start.elapsed() < Duration::from_secs(60) {
        let Ok(line) = rx.recv_timeout(Duration::from_secs(10)) else {
            break;
        };
        let answer: serde_json::Value = serde_json::from_str(&line).unwrap();
        finished = answer["id"] != "init" && done(&answer);
    }
    let _ = child.kill();
    let _ = child.wait();
    finished
}

#[test]
fn rf2_every_broken_line_of_a_flood_is_answered_under_its_own_id() {
    const BROKEN: usize = 50_000;
    let mut ids = HashSet::new();
    let all = answers_to(vec!["{".to_string(); BROKEN], |a| {
        assert!(
            ids.insert(a["id"].to_string()),
            "an id used twice: {}",
            a["id"]
        );
        ids.len() == BROKEN
    });
    assert!(all, "{} of {BROKEN} answered", ids.len());
}

/// A repeated id is the client's own doing and the protocol library may drop replies to it. Requests that are never
/// answered must not stop the ones behind them.
#[test]
fn rf3_requests_that_are_never_answered_do_not_wedge_the_server() {
    let mut lines = vec![r#"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#.to_string(); 40];
    lines.push(r#"{"jsonrpc":"2.0","id":"last","method":"tools/list"}"#.to_string());
    assert!(
        answers_to(lines, |a| a["id"] == "last"),
        "the request behind them was not answered"
    );
}

#[test]
fn rf4_every_oversize_line_is_answered_under_its_own_id() {
    const OVERSIZE: usize = 3;
    let mut ids = HashSet::new();
    let all = answers_to(vec!["x".repeat(2 * 1024 * 1024); OVERSIZE], |a| {
        assert!(
            ids.insert(a["id"].to_string()),
            "an id used twice: {}",
            a["id"]
        );
        ids.len() == OVERSIZE
    });
    assert!(all, "{} of {OVERSIZE} answered", ids.len());
}

/// A cancelled request gets no answer, so its place has to come back with the cancellation.
#[test]
fn rf5_cancelled_requests_do_not_hold_up_the_ones_behind_them() {
    const PAIRS: usize = 200;
    let mut lines = Vec::new();
    for id in 1..=PAIRS {
        lines.push(format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/list"}}"#
        ));
        lines.push(format!(
            r#"{{"jsonrpc":"2.0","method":"notifications/cancelled","params":{{"requestId":{id}}}}}"#
        ));
    }
    lines.push(r#"{"jsonrpc":"2.0","id":"last","method":"tools/list"}"#.to_string());
    let start = Instant::now();
    assert!(
        answers_to(lines, |a| a["id"] == "last"),
        "the request behind them was not answered"
    );
    let took = start.elapsed();
    assert!(took < Duration::from_secs(5), "answered after {took:?}");
}

/// The places taken under a repeated id come back with the one answer the library sends for it.
#[test]
fn rf6_repeated_ids_do_not_leave_the_server_slow() {
    const NEXT: usize = 100;
    let mut lines = vec![r#"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#.to_string(); 40];
    for n in 0..NEXT {
        lines.push(format!(
            r#"{{"jsonrpc":"2.0","id":"n{n}","method":"tools/list"}}"#
        ));
    }
    let mut left = NEXT;
    let start = Instant::now();
    assert!(
        answers_to(lines, |a| {
            left -= usize::from(a["id"].as_str().is_some_and(|i| i.starts_with('n')));
            left == 0
        }),
        "{left} of {NEXT} not answered"
    );
    let took = start.elapsed();
    assert!(took < Duration::from_secs(8), "answered after {took:?}");
}

/// Cancelling is not a way to get requests in faster than the server is done with them.
#[test]
fn rf7_a_flood_of_cancelled_requests_does_not_grow_the_memory() {
    const PAIRS: usize = 8_000;
    let mut child = Command::new(env!("CARGO_BIN_EXE_entropa-mcp"))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || {
        writeln!(input, "{INIT}").unwrap();
        writeln!(
            input,
            r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
        )
        .unwrap();
        for id in 1..=PAIRS {
            writeln!(
                input,
                r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/list"}}"#
            )
            .unwrap();
            writeln!(
                input,
                r#"{{"jsonrpc":"2.0","method":"notifications/cancelled","params":{{"requestId":{id}}}}}"#
            )
            .unwrap();
        }
        writeln!(
            input,
            r#"{{"jsonrpc":"2.0","id":"last","method":"tools/list"}}"#
        )
        .unwrap();
        input
    });
    let mut out = BufReader::new(child.stdout.take().unwrap()).lines();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(out.any(|l| l.is_ok_and(|l| l.contains(r#""id":"last""#))));
    });
    let answered = rx.recv_timeout(Duration::from_secs(120));
    let status = std::fs::read_to_string(format!("/proc/{}/status", child.id())).unwrap();
    let _ = child.kill();
    let _ = child.wait();
    drop(writer.join());
    assert_eq!(answered, Ok(true), "the last request was not answered");
    let peak: u64 = status
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.trim().strip_suffix("kB"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap();
    assert!(peak < PEAK_KB, "peak memory {peak} kB");
}
