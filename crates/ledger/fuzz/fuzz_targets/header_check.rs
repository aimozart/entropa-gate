// The oracles over one header text (ledger.id), shared by the fuzz target (fuzz_targets/witness_lines.rs) and the test of its seeds
// (tests/fuzz_seeds.rs), so every seed and every crash found later is also a normal test.
use entropa_ledger::header::{parse_header, RECORDS_2_HEADER};
use entropa_ledger::MemoryStore;

/// A header loads in a store of an empty ledger when it is one, and one that is read is written back as the same.
pub fn check_header_text(data: &[u8]) {
    let loads = MemoryStore::from_ledger_bytes(b"", b"", b"", Some(data)).is_ok();
    let header = std::str::from_utf8(data).ok().and_then(|t| parse_header(t).ok());
    if data.len() <= 1024 {
        // the header of a ledger of version 2 records is one exact text, which names no log
        assert_eq!(loads, header.is_some() || data == RECORDS_2_HEADER.as_bytes());
    }
    if let Some(h) = header {
        let id: String = h.log_id.iter().map(|b| format!("{b:02x}")).collect();
        let text = format!(r#"{{"log_id":"{id}","role":"{}","format":3}}"#, h.role);
        assert_eq!(parse_header(&text).expect("the written header reads"), h);
    }
}
