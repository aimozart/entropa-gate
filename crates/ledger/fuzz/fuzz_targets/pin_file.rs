#![no_main]
use libfuzzer_sys::fuzz_target;

include!("pin_file_check.rs");

// The witness pin file. The oracle is in pin_file_check.rs; the count of pinned statements is checked by tests/pinned_props.rs.
fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        check_pin_file(text);
    }
});
