#![no_main]
use libfuzzer_sys::fuzz_target;

include!("canon_check.rs");

// Any bytes through the canonical JSON reader; what it accepts must meet the oracles in canon_check.rs.
fuzz_target!(|data: &[u8]| {
    check_canon(data);
});
