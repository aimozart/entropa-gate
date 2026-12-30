#![no_main]
use entropa_core::merkle::{leaf_hash, root};
use entropa_core::transparency_log::Checkpoint;
use entropa_mcp::{FileSource, Server};
use libfuzzer_sys::fuzz_target;
use serde_json::{json, Value};

// The log export an operator gives the server never panics its reader, nor the tools that then read from it. No random change keeps the
// Merkle root right, so the records of an input are also loaded under a checkpoint with their own root and size.
fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let as_given = FileSource::from_json(text);
    let Ok(v) = serde_json::from_str::<Value>(text) else {
        assert!(as_given.is_err(), "an export that is not JSON was loaded");
        return;
    };
    serve(as_given, None);
    let records: Option<Vec<Vec<u8>>> = v["records"]
        .as_array()
        .and_then(|l| l.iter().map(|r| hex::decode(r.as_str()?).ok()).collect());
    let (Some(records), Ok(mut head)) = (records, serde_json::from_value::<Checkpoint>(v["checkpoint"].clone())) else {
        return;
    };
    let leaves: Vec<_> = records.iter().map(|r| leaf_hash(r)).collect();
    head.root = root(&leaves).unwrap_or_else(|| leaf_hash(b""));
    head.size = records.len();
    let hexes: Vec<String> = records.iter().map(hex::encode).collect();
    let whole = json!({"checkpoint": head, "records": hexes}).to_string();
    let loaded = FileSource::from_json(&whole);
    assert!(loaded.is_ok(), "records under their own root are refused");
    serve(loaded, Some(records.len()));
});

/// Ask the two tools that read from the log; `held` is the number of records when it is known.
fn serve(source: Result<FileSource, String>, held: Option<usize>) {
    let Ok(source) = source else { return };
    let mut server = Server::new(Vec::new(), Some(Box::new(source)));
    let head = server.call_at("log_head", &json!({}), 0);
    assert!(head.body.is_object());
    for (i, since) in [0, 1, held.unwrap_or(0)].into_iter().enumerate() {
        let args = json!({"since_index": since, "limit": 100});
        let out = server.call_at("list_records", &args, (i as u64 + 1) * 120_000);
        assert!(out.body.is_object());
    }
}
