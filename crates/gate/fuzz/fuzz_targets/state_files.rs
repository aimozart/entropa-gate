#![no_main]
use libfuzzer_sys::fuzz_target;

// The files the gate reads back (newest revocation times, trust, revocation list, approvals directory, outbox entries) and a
// work request never panic their readers; what is accepted reads as the same again after the node has written it.
fuzz_target!(|data: &[u8]| {
    let dir = std::env::temp_dir().join(format!("gate-state-fuzz-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    for f in ["work-revocations.newest", "work-trust.json"] {
        let _ = std::fs::write(dir.join(f), data);
    }
    entropa_gate::work::fuzz_state_files(&dir, data);
});
