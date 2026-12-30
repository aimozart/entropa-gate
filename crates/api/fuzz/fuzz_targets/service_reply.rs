#![no_main]
use libfuzzer_sys::fuzz_target;

// JSON replies of the services the API calls (mail, partner registry, login code documents) never panic their readers.
fuzz_target!(|data: &[u8]| {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };
    entropa_api::gmail::fuzz_reply(&v);
    entropa_api::partner_directory::fuzz_reply(&v);
    entropa_api::dashboard::fuzz_reply(&v);
});
