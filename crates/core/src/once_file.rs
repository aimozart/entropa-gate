//! The report of a run that may happen only once: its file is made before the first case, so that a run with nowhere to report to
//! never starts, and until the run ends it holds a text that nobody can take for a report.
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// A report file that was created and is not written yet.
#[derive(Debug)]
pub struct OnceFile {
    file: File,
    path: PathBuf,
    mark: String,
}

impl OnceFile {
    /// Create the file at `path`, which must not exist. The error is a fixed sentence with the reason.
    pub fn create(path: &Path) -> Result<OnceFile, &'static str> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| match e.kind() {
                ErrorKind::AlreadyExists if path.is_symlink() => {
                    "there is a link at the report path; nothing was run"
                }
                ErrorKind::AlreadyExists => {
                    "a report already exists at that path; a sealed set is run once"
                }
                ErrorKind::NotFound => {
                    "the directory of the report does not exist; nothing was run"
                }
                _ => "the report file cannot be created; nothing was run",
            })?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let mark = format!(
            "NOT A REPORT: a run was started here and did not finish. Its set may have been used in part.\nrun {}-{nanos}\n",
            std::process::id()
        );
        if file.write_all(mark.as_bytes()).is_err() || file.sync_all().is_err() {
            // made just now by this call and still without a use
            let _ = std::fs::remove_file(path);
            return Err("the report file cannot be written; nothing was run");
        }
        Ok(OnceFile {
            file,
            path: path.to_path_buf(),
            mark,
        })
    }

    /// Put the report in place of the text. If anything else is at the path by now, it is left alone and this is an error.
    pub fn finish(mut self, report: &str) -> Result<(), &'static str> {
        const FAILED: &str = "the report could not be written";
        let holds = |text: &str| std::fs::read(&self.path).is_ok_and(|b| b == text.as_bytes());
        if !holds(&self.mark) {
            return Err("another file already exists at the report path now; it was left alone");
        }
        // emptied first: a write that is cut short leaves a cut text, never a report with something else behind it
        self.file.set_len(0).map_err(|_| FAILED)?;
        self.file.seek(SeekFrom::Start(0)).map_err(|_| FAILED)?;
        self.file
            .write_all(report.as_bytes())
            .and_then(|()| self.file.sync_all())
            .map_err(|_| FAILED)?;
        let holds = std::fs::read(&self.path).is_ok_and(|b| b == report.as_bytes());
        holds.then_some(()).ok_or(FAILED)
    }

    /// Take the file away again, for a run that gave no result; a file that is no longer this one's is left alone.
    pub fn discard(self) {
        if std::fs::read(&self.path).is_ok_and(|b| b == self.mark.as_bytes()) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}
