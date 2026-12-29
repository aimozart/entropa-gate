#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

include!("envelope_check.rs");

// The release envelope, read before any signature is checked, and the manifest inside it. The oracles are in envelope_check.rs.
fuzz_target!(|data: &[u8]| {
    static KNOWN: OnceLock<Known> = OnceLock::new();
    check(KNOWN.get_or_init(Known::made), data);
});
