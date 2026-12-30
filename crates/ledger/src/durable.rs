//! Making new and replaced files durable: a new name lives in its directory, so the directory is synced after a file is
//! created or renamed into it (Unix). Windows cannot open a directory to sync it; there the name is left to the file system.

use std::fs::{self, File, OpenOptions};
use std::path::Path;

/// The error text when a new name could not be made durable.
pub const DIR_SYNC_FAILED: &str =
    "cannot make the store directory durable (a new file's name may be lost on power loss)";

/// Sync the directory `dir`, so that names created or renamed in it survive a power loss. Unix only: elsewhere this does
/// nothing (a directory cannot be opened for a sync there).
pub fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(any(test, feature = "sync-seam"))]
    if seam::note_dir_sync() {
        return Err(std::io::Error::other(
            "a directory sync failure asked for by a test",
        ));
    }
    #[cfg(unix)]
    {
        let d = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        File::open(d)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Sync a file's data (and its length).
pub fn sync_data(f: &File) -> std::io::Result<()> {
    #[cfg(any(test, feature = "sync-seam"))]
    seam::note_data_sync();
    f.sync_data()
}

/// Open the line file at `path` to append (created if missing), and say whether it was empty: its first line then needs the
/// directory synced too, see [`finish_append`].
pub fn open_append(path: &Path) -> std::io::Result<(File, bool)> {
    let f = OpenOptions::new().create(true).append(true).open(path)?;
    let empty = f.metadata()?.len() == 0;
    Ok((f, empty))
}

/// Why an append was not made durable.
#[derive(Debug)]
pub enum AppendError {
    /// Writing or syncing the file failed.
    Io(std::io::Error),
    /// The file's first line was written but its name could not be made durable; the file was cut back to empty.
    DirSync,
}

/// After writing to the file `at`, opened by [`open_append`] as `f`: sync its data, and when it was empty (its name may be new) sync
/// its directory. If that directory sync fails, the file is cut back to empty (so the next append syncs the directory again)
/// and the append is refused.
pub fn finish_append(at: &Path, f: &File, was_empty: bool) -> Result<(), AppendError> {
    sync_data(f).map_err(AppendError::Io)?;
    if was_empty && sync_dir(at.parent().unwrap_or(Path::new("."))).is_err() {
        // Windows cuts no file through a handle that may only append, so it is opened again for writing
        OpenOptions::new()
            .write(true)
            .open(at)
            .and_then(|f| f.set_len(0).and_then(|()| sync_data(&f)))
            .map_err(AppendError::Io)?;
        return Err(AppendError::DirSync);
    }
    Ok(())
}

/// Create the directory `dir` if it is missing (its parents too), one level at a time from the first missing one, syncing the
/// parent of each new level so every new name survives a power loss. If a level cannot be created or a sync fails, the levels
/// this call created are removed again (deepest first) and the error is returned; levels that were there stay.
pub fn create_dir_durably(dir: &Path) -> std::io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    // the missing levels, shallowest first
    let mut missing = Vec::new();
    let mut at = Some(dir);
    while let Some(p) = at {
        if p.as_os_str().is_empty() || p.exists() {
            break;
        }
        missing.push(p.to_path_buf());
        at = p.parent();
    }
    missing.reverse();
    let mut created: Vec<&Path> = Vec::new();
    for level in &missing {
        let made = match fs::create_dir(level) {
            Ok(()) => {
                created.push(level);
                Ok(())
            }
            // made at the same moment by someone else: not ours to remove, its name is theirs to sync
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && level.is_dir() => Ok(()),
            Err(e) => Err(e),
        };
        let synced = made.and_then(|()| sync_dir(level.parent().unwrap_or(Path::new("."))));
        if let Err(e) = synced {
            for c in created.iter().rev() {
                let _ = fs::remove_dir(c);
            }
            return Err(e);
        }
    }
    Ok(())
}

/// Create the file `dir/name` holding `bytes`, never replacing an existing file, so that after a crash it is either absent or
/// whole: the bytes are written under a temporary name in the same directory and synced, linked to `name` (which fails if `name`
/// exists), the directory is synced, then the temporary name is removed. `mode` sets the permissions on Unix. If the directory
/// sync fails, `name` is removed again and the error is returned.
pub fn create_new_durably(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let tmp = dir.join(format!(".{name}.tmp-{}-{n}", std::process::id()));
    let target = dir.join(name);
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, mode);
    #[cfg(not(unix))]
    let _ = mode;
    let written = o.open(&tmp).and_then(|mut f| {
        f.write_all(bytes)?;
        #[cfg(any(test, feature = "sync-seam"))]
        seam::note_data_sync();
        f.sync_all()
    });
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::hard_link(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    #[cfg(any(test, feature = "sync-seam"))]
    seam::note_rename();
    if let Err(e) = sync_dir(dir) {
        let _ = fs::remove_file(&target);
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let _ = fs::remove_file(&tmp);
    Ok(())
}

/// Replace the file `dir/name` with `bytes` so that after a crash it holds either the old bytes or the new ones, never a cut
/// mix: the bytes are written under a temporary name in the same directory and synced, renamed over `name`, then the directory
/// is synced. On an error before the rename the old file is untouched and the temporary name is removed.
pub fn replace_durably(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let tmp = dir.join(format!(".{name}.tmp-{}-{n}", std::process::id()));
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .and_then(|mut f| {
            f.write_all(bytes)?;
            #[cfg(any(test, feature = "sync-seam"))]
            seam::note_data_sync();
            f.sync_all()
        })
        .and_then(|()| fs::rename(&tmp, dir.join(name)));
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    #[cfg(any(test, feature = "sync-seam"))]
    seam::note_rename();
    sync_dir(dir)
}

/// Tests only (the ledger's unit tests, or the `sync-seam` feature, which only the tests of tiers, platinum and gate turn on and
/// which a release build refuses): counts this thread's directory syncs, data syncs, renames and stores opened for writing, and can make the next directory
/// sync fail (a link into place counts as a rename). It only records; with no failure asked for, nothing behaves differently.
#[cfg(any(test, feature = "sync-seam"))]
#[doc(hidden)]
pub mod seam {
    use std::cell::Cell;
    thread_local! {
        static DIR_SYNCS: Cell<u32> = const { Cell::new(0) };
        static DATA_SYNCS: Cell<u32> = const { Cell::new(0) };
        static RENAMES: Cell<u32> = const { Cell::new(0) };
        static FAIL_DIR_SYNC_IN: Cell<u32> = const { Cell::new(0) };
        static WRITER_OPENS: Cell<u32> = const { Cell::new(0) };
    }
    /// Stores opened for writing by this thread so far (each reads and checks its whole ledger).
    pub fn writer_opens() -> u32 {
        WRITER_OPENS.with(Cell::get)
    }
    pub(crate) fn note_writer_open() {
        WRITER_OPENS.with(|c| c.set(c.get() + 1));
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
        fail_after(0);
    }
    /// Let this thread's next `n` directory syncs pass and make the one after them fail.
    pub fn fail_after(n: u32) {
        FAIL_DIR_SYNC_IN.with(|f| f.set(n + 1));
    }
    pub(crate) fn note_dir_sync() -> bool {
        DIR_SYNCS.with(|c| c.set(c.get() + 1));
        FAIL_DIR_SYNC_IN.with(|f| {
            let left = f.get();
            f.set(left.saturating_sub(1));
            left == 1
        })
    }
    pub(crate) fn note_data_sync() {
        DATA_SYNCS.with(|c| c.set(c.get() + 1));
    }
    #[allow(dead_code)]
    pub(crate) fn note_rename() {
        RENAMES.with(|c| c.set(c.get() + 1));
    }
}

#[cfg(test)]
mod level_tests {
    use super::*;
    use crate::durable::seam::{count, fail_next};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    static SEQ: AtomicU32 = AtomicU32::new(0);
    fn base(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        // under the build's target directory: the ledger sources never read the environment (static check n1)
        let d = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/ledger-unit-tmp")
            .join(format!("dir-levels-{tag}-{}-{n}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn dl1_each_new_level_has_its_parent_synced() {
        let b = base("dl1");
        let d = b.join("a").join("b").join("c");
        let c0 = count();
        create_dir_durably(&d).unwrap();
        assert_eq!(
            count() - c0,
            3,
            "three new levels: the parent of each must be synced"
        );
        assert!(d.is_dir());
    }

    #[test]
    fn dl2_a_failed_sync_removes_only_what_this_call_created() {
        let b = base("dl2");
        fs::create_dir(b.join("a")).unwrap();
        let d = b.join("a").join("b").join("c");
        fail_next();
        assert!(create_dir_durably(&d).is_err());
        assert!(
            !b.join("a").join("b").exists(),
            "a level this call created is removed again"
        );
        assert!(b.join("a").is_dir(), "a level that was there stays");
    }

    #[test]
    fn dl3_an_existing_directory_syncs_nothing() {
        let b = base("dl3");
        let c0 = count();
        create_dir_durably(&b).unwrap();
        assert_eq!(count() - c0, 0);
    }
}
