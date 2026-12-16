#![no_main]
use libfuzzer_sys::fuzz_target;

include!("verify_check.rs");

// Any bytes through both token verifiers, and one-byte changes to the seed tokens; see verify_check.rs.
fuzz_target!(|data: &[u8]| {
    check_verify(data);
});
