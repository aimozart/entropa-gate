#![no_main]
use libfuzzer_sys::fuzz_target;

// Whatever the detector child writes back never panics the parent's frame and score readers.
fuzz_target!(|data: &[u8]| {
    entropa_detector_runtime::fuzz_child_output(data);
});
