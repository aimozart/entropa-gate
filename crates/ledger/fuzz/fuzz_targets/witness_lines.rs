#![no_main]
use entropa_ledger::LedgerStore;
use libfuzzer_sys::fuzz_target;

include!("header_check.rs");

// The kept witness statements (witnesses.log) of an empty ledger, and its header text, never panic the store that loads them. The
// statements that load are taken one by one by a new store too, and written back they load as the same; so does the header.
fuzz_target!(|data: &[u8]| {
    let load = |lines: &[u8]| MemoryStore::from_ledger_bytes(b"", b"", lines, None).ok();
    if let Some(store) = load(data) {
        let kept = store.witnesses();
        let mut one_by_one = MemoryStore::default();
        // an older ledger may hold a statement that ends in a carriage return: it loads, but is not taken anew
        if kept.iter().any(|w| w.ends_with('\r')) {
            assert!(kept.iter().any(|w| one_by_one.put_witness(w).is_err()));
            return;
        }
        for w in &kept {
            one_by_one.put_witness(w).expect("a loaded line is taken");
        }
        let text: String = kept.iter().map(|w| format!("{w}\n")).collect();
        let again = load(text.as_bytes()).expect("the written lines load");
        assert_eq!(again.witnesses(), kept);
        assert_eq!(one_by_one.witnesses(), kept);
    }
    check_header_text(data);
});
