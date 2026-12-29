//! Reading a file the caller named on the command line. Only a regular file (or a link to one) is read, and that is asked
//! before it is opened: opening a named pipe that nobody writes to waits for ever.
use std::fs::File;
use std::path::Path;

const NOT_REGULAR: &str = "not a regular file";

/// Open `path` if it is a regular file. It is asked again once open, in case the name was changed in between.
pub(crate) fn open(path: &Path) -> std::io::Result<File> {
    let refused = || std::io::Error::new(std::io::ErrorKind::InvalidInput, NOT_REGULAR);
    if !std::fs::metadata(path)?.is_file() {
        return Err(refused());
    }
    let f = File::open(path)?;
    if !f.metadata()?.is_file() {
        return Err(refused());
    }
    Ok(f)
}

/// All of `path`; `what` names it in the error ("the config"), never its path or content.
pub(crate) fn bytes(path: &Path, what: &str) -> Result<Vec<u8>, String> {
    let mut b = Vec::new();
    open(path)
        .and_then(|mut f| std::io::Read::read_to_end(&mut f, &mut b))
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::InvalidInput {
                format!("cannot read {what}: {NOT_REGULAR}")
            } else {
                format!("cannot read {what}")
            }
        })?;
    Ok(b)
}

/// All of `path` as UTF-8 text.
pub(crate) fn text(path: &Path, what: &str) -> Result<String, String> {
    String::from_utf8(bytes(path, what)?).map_err(|_| format!("cannot read {what}"))
}
