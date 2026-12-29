#![no_main]
use libfuzzer_sys::fuzz_target;

// The state a node keeps about its witnesses: any file content is read or refused, and never panics the reader; what is
// accepted reads as the same again after the node has written it.
fuzz_target!(|data: &[u8]| {
    let p = std::env::temp_dir().join(format!("witness-state-fuzz-{}", std::process::id()));
    if std::fs::write(&p, data).is_ok() {
        entropa_platinum::fuzz_load_state(&p);
    }
});
