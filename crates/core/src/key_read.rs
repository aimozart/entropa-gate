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

/// Open `path` once, check the open file with `private`, and read it from the same handle.
pub fn read_checked(path: &Path, private: impl FnOnce(&Metadata) -> bool) -> KeyRead {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return KeyRead::Missing,
        // Windows does not open a directory as a file: say what it is
        Err(_) if path.is_dir() => return KeyRead::NotAFile,
        Err(_) => return KeyRead::Unreadable,
    };
    let Ok(meta) = f.metadata() else {
        return KeyRead::Unreadable;
    };
    if !meta.is_file() {
        return KeyRead::NotAFile;
    }
    if !private(&meta) {
        return KeyRead::NotPrivate;
    }
    let mut text = String::new();
    match f.read_to_string(&mut text) {
        Ok(_) => KeyRead::Text(text),
        Err(_) => KeyRead::Unreadable,
    }
}
