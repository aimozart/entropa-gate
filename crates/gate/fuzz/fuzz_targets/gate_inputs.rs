#![no_main]
use libfuzzer_sys::fuzz_target;

include!("gate_check.rs");

// The gate's record request, config file and licence; see gate_check.rs.
fuzz_target!(|data: &[u8]| {
    check_gate(data);
});
