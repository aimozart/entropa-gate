//! Making new and replaced files durable: a new name lives in its directory, so the directory is synced after a file is
//! created or renamed into it (Unix). Windows cannot open a directory to sync it; there the name is left to the file system.

/// Tests only (the ledger's unit tests, or the `sync-seam` feature, which only the tests of tiers, platinum and gate turn on and
/// which a release build refuses): counts this thread's directory syncs, data syncs and renames, and can make the next directory
/// sync fail. It only records; with no failure asked for, nothing behaves differently.
#[cfg(any(test, feature = "sync-seam"))]
#[doc(hidden)]
pub mod seam {
    use std::cell::Cell;
    thread_local! {
        static DIR_SYNCS: Cell<u32> = const { Cell::new(0) };
        static DATA_SYNCS: Cell<u32> = const { Cell::new(0) };
        static RENAMES: Cell<u32> = const { Cell::new(0) };
        static FAIL_NEXT_DIR_SYNC: Cell<bool> = const { Cell::new(false) };
    }
    /// Directory syncs made by this thread so far.
    pub fn count() -> u32 {
        DIR_SYNCS.with(Cell::get)
    }
    /// Data syncs made by this thread so far.
    pub fn data_syncs() -> u32 {
        DATA_SYNCS.with(Cell::get)
    }
    /// Renames made by this thread so far.
    pub fn renames() -> u32 {
        RENAMES.with(Cell::get)
    }
    /// Make this thread's next directory sync fail.
    pub fn fail_next() {
        FAIL_NEXT_DIR_SYNC.with(|f| f.set(true));
    }
    #[allow(dead_code)]
    pub(crate) fn note_dir_sync() -> bool {
        DIR_SYNCS.with(|c| c.set(c.get() + 1));
        FAIL_NEXT_DIR_SYNC.with(|f| f.replace(false))
    }
    #[allow(dead_code)]
    pub(crate) fn note_data_sync() {
        DATA_SYNCS.with(|c| c.set(c.get() + 1));
    }
    #[allow(dead_code)]
    pub(crate) fn note_rename() {
        RENAMES.with(|c| c.set(c.get() + 1));
    }
}
