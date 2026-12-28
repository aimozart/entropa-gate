//! A request line that cannot be read (a number out of range, broken JSON) is answered, never dropped in silence.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_mcp::{pump_bounded, MAX_LINE_BYTES};
use serde_json::{json, Value};

/// What the protocol layer receives for `line`.
async fn pumped(line: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let input = format!("{line}\n");
    pump_bounded(input.as_bytes(), &mut out, MAX_LINE_BYTES)
        .await
        .unwrap();
    String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or(Value::String(l.into())))
        .map(plain)
        .collect()
}

/// An id of our own differs each time: it is written as the fixed word, so the request can be compared.
fn plain(mut line: Value) -> Value {
    if line["id"]
        .as_str()
        .is_some_and(|id| id.starts_with("entropa-"))
    {
        line["id"] = json!("unreadable_request");
    }
    line
}

fn refusal(id: Value) -> Vec<Value> {
    vec![json!({"jsonrpc":"2.0","id":id,"method":"entropa/unreadable_request"})]
}

#[tokio::test]
async fn ur1_a_number_out_of_range_is_answered_under_the_request_id() {
    let big = format!("1{}", "0".repeat(400));
    for n in [big.as_str(), "1e999", "-1e999"] {
        let line = format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"list_records","arguments":{{"limit":{n}}}}}}}"#
        );
        assert_eq!(pumped(&line).await, refusal(json!(7)), "{n}");
    }
    let line = r#"{"params":1e999,"method":"tools/list","id":"abc","jsonrpc":"2.0"}"#;
    assert_eq!(pumped(line).await, refusal(json!("abc")));
}

#[tokio::test]
async fn ur2_a_line_with_no_readable_id_is_answered_under_a_fixed_one() {
    for line in ["{", r#"{"jsonrpc":"2.0","id":1e999,"method":"tools/list"}"#] {
        assert_eq!(
            pumped(line).await,
            refusal(json!("unreadable_request")),
            "{line}"
        );
    }
}

#[tokio::test]
async fn ur3_readable_lines_notifications_and_blank_lines_are_unchanged() {
    for line in [
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "",
    ] {
        let mut out = Vec::new();
        let input = format!("{line}\n");
        pump_bounded(input.as_bytes(), &mut out, MAX_LINE_BYTES)
            .await
            .unwrap();
        assert_eq!(out, input.as_bytes(), "{line}");
    }
    // a notification that cannot be read has no id and gets no answer
    let line = r#"{"jsonrpc":"2.0","method":"notifications/progress","params":1e999}"#;
    assert_eq!(pumped(line).await, vec![Value::String(line.into())]);
}
