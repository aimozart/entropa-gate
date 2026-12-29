//! A witness statement that ends in a carriage return would lose it on the next load, so it is not stored; ledgers that hold one
//! still load.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_ledger::{FileStore, LedgerStore, MemoryStore};

#[test]
fn we1_a_statement_that_ends_in_a_carriage_return_is_not_stored_and_a_stored_one_still_loads() {
    let dir = std::env::temp_dir().join(format!("witness-line-end-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut file = FileStore::open(&dir).unwrap();
    let mut memory = MemoryStore::default();
    for s in ["{\"a\":1}\r", "{\"a\":1} \r\r"] {
        assert!(memory.put_witness(s).is_err(), "memory took {s:?}");
        assert!(file.put_witness(s).is_err(), "file took {s:?}");
    }
    // inside the text it is white space like any other
    let inside = "{\"a\":\r1}";
    memory.put_witness(inside).unwrap();
    file.put_witness(inside).unwrap();
    drop(file);
    assert_eq!(FileStore::open(&dir).unwrap().witnesses(), [inside]);
    std::fs::write(dir.join("witnesses.log"), "{\"a\":1}\r\r\n").unwrap();
    assert_eq!(FileStore::open(&dir).unwrap().witnesses().len(), 1);
}
