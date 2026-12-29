//! A test's own scratch folder in the temp folder, taken away again when the test passes and kept when it fails. Included by the tests
//! that write much (`#[path]` from other crates).
use std::ops::Deref;
use std::path::{Path, PathBuf};

/// The folder `name` in the temp folder. Only a folder this value made itself is ever removed, by its full name: one that was there
/// before is used and left alone.
pub struct Scratch {
    at: PathBuf,
    made: bool,
}

impl Scratch {
    pub fn new(name: &str) -> Scratch {
        let at = std::env::temp_dir().join(name);
        let made = std::fs::create_dir(&at).is_ok();
        assert!(at.is_dir(), "no scratch folder {}", at.display());
        Scratch { at, made }
    }
}
impl Deref for Scratch {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.at
    }
}
impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.at
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        // a link inside is removed as a link; a folder that cannot be removed is no failure of the test
        if self.made && !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.at);
        }
    }
}
