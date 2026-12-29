//! The seeds of the witness line fuzz target are accepted, so a seed that goes stale fails here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_ledger::MemoryStore;

#[test]
fn every_seed_is_accepted_by_the_reader_it_is_for() {
    let seeds = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/seeds/witness_lines");
    let mut n = 0;
    for e in std::fs::read_dir(seeds).unwrap() {
        let p = e.unwrap().path();
        let data = std::fs::read(&p).unwrap();
        let ok = if p.ends_with("header") {
            MemoryStore::from_ledger_bytes(b"", b"", b"", Some(&data)).is_ok()
        } else {
            MemoryStore::from_ledger_bytes(b"", b"", &data, None).is_ok()
        };
        assert!(ok, "{}", p.display());
        n += 1;
    }
    assert!(n >= 3, "only {n} seeds");
}
