#![no_main]
use entropa_council::{canonical_bytes, decode_event, event_digest};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

/// True if an object in `v`, at any depth, has a key named `sig`.
fn holds_sig_key(v: &Value) -> bool {
    match v {
        Value::Object(m) => m.contains_key("sig") || m.values().any(holds_sig_key),
        Value::Array(a) => a.iter().any(holds_sig_key),
        _ => false,
    }
}

// The strict decoder never panics. Anything it accepts has canonical bytes that parse as JSON and hold everything the payload
// holds except its signature (no object in them has a key named sig; the word may be a value, such as a finding id), the
// digest is a pure function of those bytes, decoding the same payload twice gives the same event, and a payload that
// contains a canary token is never accepted (P0).
fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let decoded = decode_event(text);
    if text.contains("ENTROPA-CANARY-") {
        assert!(decoded.is_err(), "a canary token was accepted");
    }
    if let Ok(e) = decoded {
        let c = canonical_bytes(&e);
        let signed: Value = serde_json::from_slice(&c).expect("the canonical bytes are JSON");
        assert!(!holds_sig_key(&signed), "the canonical bytes hold a signature");
        let mut sent: Value = serde_json::from_str(text).expect("an accepted payload is JSON");
        let sig = sent.as_object_mut().and_then(|m| m.remove("sig"));
        assert!(sig.is_some(), "an event without a signature was accepted");
        assert_eq!(sent, signed, "the canonical bytes are not the payload without its signature");
        assert_eq!(event_digest(&c), event_digest(&canonical_bytes(&e)));
        assert_eq!(decode_event(text).ok(), Some(e));
    }
});
