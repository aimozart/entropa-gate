//! The file store and the byte loader read the same ledger bytes and must refuse them the same way. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_ledger::{FileStore, LedgerError, MemoryStore};

#[test]
fn le1_a_ledger_file_that_is_not_text_is_corrupt_to_both_loaders() {
    let dir = std::env::temp_dir().join(format!("loader-errors-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for file in ["records.log", "checkpoints.log", "witnesses.log"] {
        for f in ["records.log", "checkpoints.log", "witnesses.log"] {
            let bytes: &[u8] = if f == file { b"\xff\n" } else { b"" };
            std::fs::write(dir.join(f), bytes).unwrap();
        }
        let part = |f: &str| std::fs::read(dir.join(f)).unwrap();
        let from_bytes = MemoryStore::from_ledger_bytes(
            &part("records.log"),
            &part("checkpoints.log"),
            &part("witnesses.log"),
            None,
        );
        assert!(
            matches!(from_bytes, Err(LedgerError::Corrupt(_))),
            "{file}: bytes"
        );
        let from_files = FileStore::open_read_only(&dir).map(|_| ());
        assert!(
            matches!(from_files, Err(LedgerError::Corrupt(_))),
            "{file}: {from_files:?}"
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
