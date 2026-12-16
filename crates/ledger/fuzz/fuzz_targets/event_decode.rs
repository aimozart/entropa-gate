#![no_main]
use libfuzzer_sys::fuzz_target;

include!("event_check.rs");

// Any text through the strict event reader; what it accepts must meet the oracles in event_check.rs.
fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        check_event(text);
    }
});
