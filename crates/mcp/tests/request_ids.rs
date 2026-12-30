//! Which request ids the running server answers under. MCP asks for a text or a whole number. A request with any other id gets an
//! error without an id, or, when its line is not JSON either, under an id of the server's own, or no answer; never one under an id
//! that another request of its sender could have.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

/// The server's answers to `lines`, one for each, after the handshake.
fn answers(lines: &[String]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_entropa-mcp"))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut next = || -> Value { serde_json::from_str(&output.next().unwrap().unwrap()).unwrap() };
    let init = r#"{"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#;
    writeln!(input, "{init}").unwrap();
    assert_eq!(next()["id"], "init");
    writeln!(
        input,
        r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
    )
    .unwrap();
    let got = lines
        .iter()
        .map(|l| {
            writeln!(input, "{l}").unwrap();
            next()
        })
        .collect();
    drop(input);
    assert!(child.wait().unwrap().success());
    got
}

/// A line that can be read, and one that is not JSON because of a number out of range.
fn line(id: &str, readable: bool) -> String {
    let rest = if readable {
        ""
    } else {
        r#","params":{"x":1e999}"#
    };
    format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/list"{rest}}}"#)
}

#[test]
fn ri1_a_text_or_a_whole_number_of_64_bits_comes_back_as_it_was() {
    let sent = [
        ("7", json!(7)),
        ("-7", json!(-7)),
        ("9007199254740993", json!(9_007_199_254_740_993_i64)),
        ("9223372036854775807", json!(i64::MAX)),
        (r#""a""#, json!("a")),
        // the same value written in another way
        ("1e3", json!(1000)),
        (r#""\u0041""#, json!("A")),
    ];
    for readable in [true, false] {
        let lines: Vec<_> = sent.iter().map(|(id, _)| line(id, readable)).collect();
        for ((id, want), a) in sent.iter().zip(answers(&lines)) {
            assert_eq!(&a["id"], want, "{id}: {a}");
            assert_eq!(a.get("result").is_some(), readable, "{id}: {a}");
        }
    }
}

#[test]
fn ri2_any_other_id_gets_an_error_that_does_not_name_it() {
    let numbers = [
        "1.5",
        "0.1234567890123456789",
        "92.90000000000000568434",
        "9223372036854775808",
        "18446744073709551616",
        "123456789012345678901234567890",
    ];
    let others = ["true", "false", "[1]", "{}"];
    let invalid = |id: &str, a: &Value| {
        assert_eq!(a.get("id"), None, "{id}: {a}");
        assert_eq!(a["error"]["code"], json!(-32600), "{id}: {a}");
    };
    let readable = [&numbers[..], &others, &["null"]].concat();
    let lines: Vec<_> = readable.iter().map(|id| line(id, true)).collect();
    for (id, a) in readable.iter().zip(answers(&lines)) {
        invalid(id, &a);
    }
    let lines: Vec<_> = numbers.iter().map(|id| line(id, false)).collect();
    for (id, a) in numbers.iter().zip(answers(&lines)) {
        invalid(id, &a);
    }
    let lines: Vec<_> = others.iter().map(|id| line(id, false)).collect();
    for (id, a) in others.iter().zip(answers(&lines)) {
        assert!(
            a["id"].as_str().unwrap().starts_with("entropa-"),
            "{id}: {a}"
        );
        assert!(a.get("error").is_some(), "{id}: {a}");
    }
    // one that is not JSON and has the id null is passed over like a notification: the next answer is the next request's
    let next = answers(&[format!("{}\n{}", line("null", false), line("8", true))]);
    assert_eq!(next[0]["id"], json!(8));
}
