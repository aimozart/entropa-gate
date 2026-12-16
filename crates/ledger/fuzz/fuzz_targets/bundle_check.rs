// F1: the oracles over one bundle text, shared by the fuzz target (fuzz_targets/bundle_verify.rs) and the replay test
// (tests/fuzz_replay_bundle.rs), so every seed and every crash found later is also a normal test.
//
// An accepted bundle must: hold exactly the records its signed head covers (with one receipt and one signature each),
// report as many checkpoints as it holds and one consistency proof between each pair, name a 16-digit log fingerprint,
// and verify the same way when pinned to that fingerprint. Any text may be refused, never panic.

/// Check one bundle text against the F1 oracles (panics on a broken oracle).
pub fn check_bundle(text: &str) {
    let Ok(r) = entropa_ledger::verify_bundle(text) else {
        return;
    };
    let v: serde_json::Value = serde_json::from_str(text).expect("an accepted bundle is JSON");
    let head = v["head"]["size"].as_u64().expect("an accepted bundle has a head size");
    assert_eq!(r.records as u64, head, "records against the signed head");
    assert_eq!(r.receipts, r.records, "one receipt per record");
    assert_eq!(r.signatures, r.records, "one signature per record");
    let cps = v["checkpoints"].as_array().expect("checkpoints").len();
    assert_eq!(r.checkpoints, cps, "every checkpoint counted");
    assert_eq!(r.consistency + 1, cps, "one consistency proof between each pair");
    assert_eq!(r.log_fingerprint.len(), 16, "a 16-digit log fingerprint");
    assert_eq!(
        entropa_ledger::verify_bundle_pinned(text, &r.log_fingerprint).ok(),
        Some(r),
        "pinned to its own key, the same verdict"
    );
}

/// The bundle text with its last `k` records and receipts removed (None when it is not a bundle-shaped JSON object).
pub fn without_last(text: &str, k: usize) -> Option<String> {
    let mut v: serde_json::Value = serde_json::from_str(text).ok()?;
    for key in ["records", "receipts"] {
        let a = v.get_mut(key)?.as_array_mut()?;
        let n = a.len();
        a.truncate(n.saturating_sub(k));
    }
    Some(v.to_string())
}
