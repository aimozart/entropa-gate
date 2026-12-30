#![no_main]
use libfuzzer_sys::fuzz_target;

// What the queue delivers (push envelope, queued message, pull response) never panics its decoder. Any result is fine;
// a crash or hang is not.
fuzz_target!(|data: &[u8]| {
    entropa_api::transparency_proto::fuzz_queued(data);
    entropa_api::pull_subscriber::fuzz_pull_response(data);
});
