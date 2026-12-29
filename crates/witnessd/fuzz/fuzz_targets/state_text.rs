#![no_main]
use libfuzzer_sys::fuzz_target;

// The witness service's stored state: text that is accepted is exactly what the service writes for that state.
fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        entropa_witnessd::fuzz_state_text(text);
    }
});
