//! Reading a file the caller named on the command line, with an error that names what it was for and never its path or
//! content. Which files are read at all is one rule for every program: `entropa_core::key_read::open_regular`.
use entropa_core::key_read::read_regular;
use std::path::Path;

/// All of `path`; `what` names it in the error ("the config").
pub(crate) fn bytes(path: &Path, what: &str) -> Result<Vec<u8>, String> {
    read_regular(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::InvalidInput {
            format!("cannot read {what}: not a regular file")
        } else {
            format!("cannot read {what}")
        }
    })
}

/// All of `path` as UTF-8 text.
pub(crate) fn text(path: &Path, what: &str) -> Result<String, String> {
    String::from_utf8(bytes(path, what)?).map_err(|_| format!("cannot read {what}"))
}
