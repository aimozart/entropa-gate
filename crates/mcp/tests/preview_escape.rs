//! Record previews show characters a reader cannot see (controls, bidirectional and zero-width formatting, tag and
//! variation-selector characters) as visible escapes `\u{...}`, and a backslash as `\\`, so record text cannot hide
//! or reorder what a model or person is shown. Previews stay at most 128 characters and never end inside an escape.
//! All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_core::transparency_log::{encode_record, TransparencyLog};
use entropa_core::Probe;
use entropa_mcp::Server;
use serde_json::{json, Value};

/// One of each kind: C0 and C1 controls, DEL, bidi embeddings, overrides and isolates, marks, zero-width characters,
/// the byte-order mark, line and paragraph separators, a soft hyphen, tag characters and variation selectors.
const HIDDEN: [char; 21] = [
    '\n',
    '\r',
    '\t',
    '\u{1b}',
    '\u{0}',
    '\u{7f}',
    '\u{85}',
    '\u{202e}',
    '\u{2066}',
    '\u{200f}',
    '\u{061c}',
    '\u{200b}',
    '\u{200d}',
    '\u{2060}',
    '\u{feff}',
    '\u{2028}',
    '\u{ad}',
    '\u{e0041}',
    '\u{e007f}',
    '\u{fe0f}',
    '\u{e0100}',
];

fn server_with(
    texts: &[(&str, &str)],
) -> (
    Server,
    TransparencyLog,
    entropa_core::transparency_log::Checkpoint,
) {
    let mut log = TransparencyLog::new();
    for (p, l) in texts {
        log.append(&encode_record(p, Some(l)).unwrap());
    }
    let probe = Probe::spawn();
    let head = log.checkpoint(&probe, 1_700_000_000);
    let records = (0..texts.len())
        .map(|i| log.receipt(i, &head).unwrap().record)
        .collect();
    let src = MemSource {
        head: head.clone(),
        records,
    };
    (
        Server::new(vec![probe.pubkey_hex()], Some(Box::new(src))),
        log,
        head,
    )
}

fn listed(s: &mut Server) -> Vec<Value> {
    ok(call(s, "list_records", json!({})))
        .get("records")
        .unwrap()
        .as_array()
        .unwrap()
        .clone()
}

fn assert_visible(preview: &Value, what: &str) {
    let p = preview.as_str().unwrap();
    for c in HIDDEN {
        assert!(
            !p.contains(c),
            "{what}: U+{:04X} reached the preview: {p:?}",
            c as u32
        );
    }
    for e in [
        "\\u{a}",
        "\\u{1b}",
        "\\u{202e}",
        "\\u{200b}",
        "\\u{e0041}",
        "\\u{fe0f}",
    ] {
        assert!(p.contains(e), "{what}: no visible {e} in {p:?}");
    }
}

fn planted() -> String {
    let mut s = String::from("pay ");
    s.extend(HIDDEN);
    s.push_str(" end");
    s
}

#[test]
fn pe1_list_records_shows_hidden_characters_as_escapes_in_payload_and_label() {
    let text = planted();
    let (mut s, _, _) = server_with(&[(&text, &text)]);
    let r = &listed(&mut s)[0]["preview"];
    assert_visible(&r["payload_preview"], "payload");
    assert_visible(&r["label_preview"], "label");
}

#[test]
fn pe2_verify_receipt_shows_the_same_escapes() {
    let text = planted();
    let (mut s, log, head) = server_with(&[(&text, "label")]);
    let b = ok(call(
        &mut s,
        "verify_receipt",
        json!({"receipt": receipt_json(&log.receipt(0, &head).unwrap())}),
    ));
    assert_visible(&b["record"]["payload_preview"], "receipt payload");
}

#[test]
fn pe3_a_literal_backslash_is_doubled_so_text_cannot_pass_for_an_escape() {
    let (mut s, _, _) = server_with(&[("a \\u{202e} b", "l"), ("a \u{202e} b", "l")]);
    let rows = listed(&mut s);
    assert_eq!(rows[0]["preview"]["payload_preview"], "a \\\\u{202e} b");
    assert_eq!(rows[1]["preview"]["payload_preview"], "a \\u{202e} b");
}

#[test]
fn pe4_escaped_previews_stay_within_128_characters_and_end_on_a_whole_escape() {
    let text = "\u{202e}".repeat(100);
    let (mut s, _, _) = server_with(&[(&text, "l")]);
    let p = &listed(&mut s)[0]["preview"];
    assert_eq!(p["payload_preview"], "\\u{202e}".repeat(16));
    assert_eq!(p["payload_truncated"], true);
}

#[test]
fn pe5_ordinary_text_in_any_script_is_unchanged() {
    let text = "héllo Привет 你好 👍 ok";
    let (mut s, _, _) = server_with(&[(text, "étiquette")]);
    let p = &listed(&mut s)[0]["preview"];
    assert_eq!(p["payload_preview"], text);
    assert_eq!(p["label_preview"], "étiquette");
    assert_eq!(p["payload_truncated"], false);
}
