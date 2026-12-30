#![no_main]
use libfuzzer_sys::fuzz_target;

#[allow(dead_code)]
#[path = "../../src/svg_allow_differential.rs"]
mod second_reader;

// The allow-list for an svg logo never panics, and whatever it accepts is well-formed and holds only what is listed for a second,
// independent XML reader too.
fuzz_target!(|data: &[u8]| {
    if !entropa_gate::fuzz_svg_logo(data) {
        return;
    }
    let text = std::str::from_utf8(data).expect("accepted, but not text");
    if let Some(why) = second_reader::objection(text) {
        panic!("accepted, but the second reader objects: {why}");
    }
});
