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

/// One record per hidden character: C0 and C1 controls and DEL; every listed format character, with both ends of each
/// range (bidirectional marks, embeddings, overrides and isolates, zero-width characters, the byte-order mark, the soft
/// hyphen, tag characters and the other invisible format characters); line and paragraph separators; variation selectors.
const HIDDEN: [char; 57] = [
    '\u{0}',
    '\u{9}',
    '\u{a}',
    '\u{d}',
    '\u{1b}',
    '\u{1f}',
    '\u{7f}',
    '\u{80}',
    '\u{85}',
    '\u{9f}',
    '\u{ad}',
    '\u{600}',
    '\u{605}',
    '\u{61c}',
    '\u{6dd}',
    '\u{70f}',
    '\u{890}',
    '\u{891}',
    '\u{8e2}',
    '\u{180e}',
    '\u{200b}',
    '\u{200c}',
    '\u{200d}',
    '\u{200e}',
    '\u{200f}',
    '\u{2028}',
    '\u{2029}',
    '\u{202a}',
    '\u{202b}',
    '\u{202c}',
    '\u{202d}',
    '\u{202e}',
    '\u{2060}',
    '\u{2064}',
    '\u{2066}',
    '\u{2069}',
    '\u{206a}',
    '\u{206f}',
    '\u{fe00}',
    '\u{fe0f}',
    '\u{feff}',
    '\u{fff9}',
    '\u{fffb}',
    '\u{110bd}',
    '\u{110cd}',
    '\u{13430}',
    '\u{1343f}',
    '\u{1bca0}',
    '\u{1bca3}',
    '\u{1d173}',
    '\u{1d17a}',
    '\u{e0001}',
    '\u{e0020}',
    '\u{e0041}',
    '\u{e007f}',
    '\u{e0100}',
    '\u{e01ef}',
];

fn escape(c: char) -> String {
    format!("\\u{{{:x}}}", c as u32)
}

/// Records `x<c>` with the label `y<c>`, one per hidden character.
fn hidden_texts() -> Vec<(String, String)> {
    HIDDEN
        .iter()
        .map(|c| (format!("x{c}"), format!("y{c}")))
        .collect()
}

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
    ok(call(s, "list_records", json!({"limit": 100})))
        .get("records")
        .unwrap()
        .as_array()
        .unwrap()
        .clone()
}

#[test]
fn pe1_list_records_shows_each_hidden_character_as_its_escape_in_payload_and_label() {
    let texts = hidden_texts();
    let refs: Vec<(&str, &str)> = texts
        .iter()
        .map(|(p, l)| (p.as_str(), l.as_str()))
        .collect();
    let (mut s, _, _) = server_with(&refs);
    let rows = listed(&mut s);
    assert_eq!(rows.len(), HIDDEN.len());
    for (r, c) in rows.iter().zip(HIDDEN) {
        let p = &r["preview"];
        assert_eq!(
            p["payload_preview"],
            format!("x{}", escape(c)),
            "payload U+{:04X}",
            c as u32
        );
        assert_eq!(
            p["label_preview"],
            format!("y{}", escape(c)),
            "label U+{:04X}",
            c as u32
        );
    }
}

#[test]
fn pe2_verify_receipt_shows_each_hidden_character_as_its_escape() {
    let texts = hidden_texts();
    let refs: Vec<(&str, &str)> = texts
        .iter()
        .map(|(p, l)| (p.as_str(), l.as_str()))
        .collect();
    let (mut s, log, head) = server_with(&refs);
    for (i, c) in HIDDEN.iter().enumerate() {
        // spaced on the test clock so the rate limit (30 calls a minute) is never reached
        let b = ok(call_at(
            &mut s,
            "verify_receipt",
            json!({"receipt": receipt_json(&log.receipt(i, &head).unwrap())}),
            T0 + i as u64 * 2_100,
        ));
        assert_eq!(
            b["record"]["payload_preview"],
            format!("x{}", escape(*c)),
            "U+{:04X}",
            *c as u32
        );
        assert_eq!(
            b["record"]["label_preview"],
            format!("y{}", escape(*c)),
            "U+{:04X}",
            *c as u32
        );
    }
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
