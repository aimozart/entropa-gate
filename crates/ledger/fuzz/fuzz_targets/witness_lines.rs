#![no_main]
use entropa_ledger::MemoryStore;
use libfuzzer_sys::fuzz_target;

// The kept witness statements (witnesses.log) of an empty ledger, and its header text, never panic the store that loads them.
fuzz_target!(|data: &[u8]| {
    let _ = MemoryStore::from_ledger_bytes(b"", b"", data, None);
    let _ = MemoryStore::from_ledger_bytes(b"", b"", b"", Some(data));
});
