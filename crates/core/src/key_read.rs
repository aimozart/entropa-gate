//! Reading a key file once: open it, check the OPEN file (a regular file, and private by the caller's rule), and read the key
//! from that same handle. Checking by path and then reading by path again would let a file swapped in between be used.
use std::fs::{File, Metadata};
use std::io::Read;
use std::path::Path;

/// What reading a key file gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyRead {
    /// The file's text, read from the handle that was checked.
    Text(String),
    /// There is no file at the path.
    Missing,
    /// The path is not a regular file (a directory, for example).
    NotAFile,
    /// The caller's check refused the open file (readable by others, for example).
    NotPrivate,
    /// The file could not be opened or read, or is not text.
    Unreadable,
}

/// Open the regular file at `path` (or at the end of a link). Anything else is an `InvalidInput` error, asked before it is
/// opened, since opening a named pipe that nobody writes to waits for ever, and once more on the open file.
pub fn open_regular(path: &Path) -> std::io::Result<File> {
    let refused = || std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file");
    if !std::fs::metadata(path)?.is_file() {
        return Err(refused());
    }
    let f = File::open(path)?;
    if !f.metadata()?.is_file() {
        return Err(refused());
    }
    Ok(f)
}

/// Open the lock file at `path` for reading and writing, or make it with `create`, which must use `create_new`: a link that leads
/// nowhere is then an error, and no file is made at its other end. Only a regular file is opened (a link to one is followed).
pub fn open_lock(
    path: &Path,
    create: impl FnOnce() -> std::io::Result<File>,
) -> std::io::Result<File> {
    use std::io::ErrorKind::{AlreadyExists, InvalidInput, NotFound};
    let existing = || {
        if !std::fs::metadata(path)?.is_file() {
            return Err(std::io::Error::new(InvalidInput, "not a regular file"));
        }
        File::options().read(true).write(true).open(path)
    };
    match existing() {
        Err(e) if e.kind() == NotFound => match create() {
            // made at the same moment by another process, or a link that leads nowhere (not found again)
            Err(e) if e.kind() == AlreadyExists => existing(),
            made => made,
        },
        opened => opened,
    }
}

/// A lock file whose lock is held, given up when this is dropped. Closing the file alone would not do: a program that another thread
/// starts at that moment holds a copy of every open file until it runs, and the lock would live on in that copy.
#[derive(Debug)]
pub struct HeldLock(File);

impl HeldLock {
    /// `file`, on which the caller has just taken the lock.
    pub fn of(file: File) -> HeldLock {
        HeldLock(file)
    }
}

impl Drop for HeldLock {
    fn drop(&mut self) {
        // where this fails the lock goes with the last copy of the file, as before
        let _ = self.0.unlock();
    }
}

/// All of the regular file at `path`, opened by [`open_regular`].
pub fn read_regular(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut b = Vec::new();
    open_regular(path)?.read_to_end(&mut b)?;
    Ok(b)
}

/// Open `path` once, check the open file with `private`, and read it from the same handle.
pub fn read_checked(path: &Path, private: impl FnOnce(&Metadata) -> bool) -> KeyRead {
    let mut f = match open_regular(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return KeyRead::Missing,
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => return KeyRead::NotAFile,
        Err(_) => return KeyRead::Unreadable,
    };
    let Ok(meta) = f.metadata() else {
        return KeyRead::Unreadable;
    };
    if !private(&meta) {
        return KeyRead::NotPrivate;
    }
    let mut text = String::new();
    match f.read_to_string(&mut text) {
        Ok(_) => KeyRead::Text(text),
        Err(_) => KeyRead::Unreadable,
    }
}
