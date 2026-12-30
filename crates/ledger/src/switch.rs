//! The lock of a ledger that holds version 2 records. Every writer of every age takes its lock on the FILE `.lock` first. Once `.lock`
//! is a FOLDER, none of them gets in, also one that does not know the header; a writer of version 2 locks `.lock/writer` in it.
use crate::store::{io, locked, LOCK};
use crate::LedgerError;
use entropa_core::key_read::HeldLock;
use std::fs;
use std::path::Path;

/// The new folder until it has its place, and the old file after a change of places in one step.
const BESIDE: &str = ".lock.swap";
const WRITER: &str = "writer";

/// Whether the lock is a folder.
pub(crate) fn lock_is_folder(dir: &Path) -> bool {
    fs::metadata(dir.join(LOCK)).is_ok_and(|m| m.is_dir())
}

/// Takes the lock inside the folder; the folder is made when nothing at all is there (a ledger restored without it).
pub(crate) fn take_folder_lock(dir: &Path) -> Result<HeldLock, LedgerError> {
    match fs::create_dir(dir.join(LOCK)) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(io(e)),
        _ => {}
    }
    locked(&dir.join(LOCK).join(WRITER))
}

/// Puts a folder in the place of the lock file, whose lock the caller holds: in one step where the system has it, so that `.lock` is
/// there at every moment. Else in two, and a file somebody makes between them is left alone and stops this. What an earlier try left
/// beside the lock is used or taken away.
pub(crate) fn lock_becomes_folder(
    dir: &Path,
    one_step: bool,
    between: impl FnOnce(),
) -> Result<(), LedgerError> {
    let (lock, beside) = (dir.join(LOCK), dir.join(BESIDE));
    sweep(dir)?;
    fs::create_dir(&beside).map_err(io)?;
    if !(one_step && exchange(&lock, &beside).map_err(io)?) {
        // nobody can hold the old file from here on; the header has closed the ledger to every program that knows it
        fs::remove_file(&lock).map_err(io)?;
        between();
        // a folder never takes the place of a file by a rename; on a system where it might, it is asked first
        if fs::symlink_metadata(&lock).is_ok() {
            return Err(LedgerError::Io(
                "another program made a lock file while the ledger was being changed to version 2; give the same command again"
                    .into(),
            ));
        }
        fs::rename(&beside, &lock).map_err(io)?;
    }
    sweep(dir)?;
    crate::durable::sync_dir(dir)
        .map_err(|_| LedgerError::Io(crate::durable::DIR_SYNC_FAILED.into()))
}

/// Takes away what stands beside the lock: the old lock file, which holds no data, or a folder with nothing in it.
pub(crate) fn sweep(dir: &Path) -> Result<(), LedgerError> {
    let beside = dir.join(BESIDE);
    let gone = match fs::symlink_metadata(&beside) {
        Err(_) => return Ok(()),
        Ok(m) if m.is_dir() => fs::remove_dir(&beside),
        Ok(_) => fs::remove_file(&beside),
    };
    gone.map_err(io)
}

/// Lets the two names change places in one step; `false` where the system or the file system has no such step.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn exchange(a: &Path, b: &Path) -> std::io::Result<bool> {
    use rustix::fs::{renameat_with, RenameFlags, CWD};
    use rustix::io::Errno;
    match renameat_with(CWD, a, CWD, b, RenameFlags::EXCHANGE) {
        Ok(()) => Ok(true),
        Err(e) if [Errno::INVAL, Errno::NOSYS, Errno::NOTSUP].contains(&e) => Ok(false),
        Err(e) => Err(e.into()),
    }
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn exchange(_a: &Path, _b: &Path) -> std::io::Result<bool> {
    Ok(false)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::lock_becomes_folder;
    use std::path::PathBuf;

    fn dir(tag: &str) -> PathBuf {
        // under the build's target directory: the ledger sources never read the environment (static check n1)
        let d = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/ledger-unit-tmp")
            .join(format!("switch-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(".lock"), "").unwrap();
        d
    }

    #[test]
    fn a_folder_takes_the_place_of_the_lock_file_in_one_step_and_in_two() {
        for one_step in [true, false] {
            let d = dir(if one_step { "one" } else { "two" });
            lock_becomes_folder(&d, one_step, || ()).unwrap();
            assert!(d.join(".lock").is_dir(), "{one_step}");
            assert_eq!(
                std::fs::read_dir(&d).unwrap().count(),
                1,
                "nothing beside it"
            );
            std::fs::remove_dir_all(&d).unwrap();
        }
    }

    #[test]
    fn a_lock_file_somebody_makes_between_the_two_steps_stops_the_switch() {
        let d = dir("between");
        let made = || std::fs::write(d.join(".lock"), "").unwrap();
        assert!(lock_becomes_folder(&d, false, made).is_err());
        assert!(d.join(".lock").is_file(), "theirs is left as it is");
        lock_becomes_folder(&d, false, || ()).unwrap();
        assert!(d.join(".lock").is_dir());
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
