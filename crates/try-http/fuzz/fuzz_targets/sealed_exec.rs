#![no_main]
use libfuzzer_sys::fuzz_target;

// The sealed runner's two readers of bytes from outside (an HTTP response head and the case file) never panic. Any result is
// fine; a crash or hang is not.
fuzz_target!(|data: &[u8]| {
    entropa_try_http::sealed::fuzz_inputs(data);
});
