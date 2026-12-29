//! The one scored run: every refusal happens before the first case runs; the report is created once (create-new) and holds counts, bounds and ids only.
use crate::forecast::{self, Forecast};
use crate::report::{self, PreregInfo};
use crate::{prereg, set, target, Refusal};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Everything `sealed` needs.
#[derive(Debug, Clone)]
pub struct Options {
    /// The set file.
    pub file: PathBuf,
    /// The expected sha256 of the set file (hex).
    pub sha: String,
    /// The report file to create (must not exist).
    pub out: PathBuf,
    /// The target file.
    pub target: PathBuf,
    /// Extra arguments for the target.
    pub args: Vec<String>,
    /// The forecast file.
    pub forecast: Option<PathBuf>,
    /// A pre-registration record file and the public key it must verify under.
    pub prereg: Option<(PathBuf, String)>,
    /// Run without a pre-registration (the report says so).
    pub no_prereg: bool,
    /// The runner file whose hash is recorded (default: the running executable).
    pub runner: Option<PathBuf>,
    /// A local ledger directory that must hold the pre-registration's anchor record.
    pub anchor_ledger: Option<PathBuf>,
}

/// A copy of the target's bytes in a new directory only this user can open, removed when the run ends.
struct PrivateCopy {
    dir: std::path::PathBuf,
    path: std::path::PathBuf,
}

impl PrivateCopy {
    fn new(target: &Path, bytes: &[u8]) -> Result<PrivateCopy, Refusal> {
        let fail = || Refusal::new("a private copy of the target cannot be made");
        // the clock alone does not tell two calls apart: threads of one process can read the same value
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "entropa-check-{}-{seq}-{nanos}",
            std::process::id()
        ));
        // create_dir fails if the name exists, so the directory is ours and new
        std::fs::create_dir(&dir).map_err(|_| fail())?;
        let copy = PrivateCopy {
            path: dir.join(target.file_name().ok_or_else(fail)?),
            dir,
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&copy.dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| fail())?;
        }
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&copy.path)
            .map_err(|_| fail())?;
        std::io::Write::write_all(&mut f, bytes).map_err(|_| fail())?;
        f.sync_all().map_err(|_| fail())?;
        drop(f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&copy.path, std::fs::Permissions::from_mode(0o500))
                .map_err(|_| fail())?;
        }
        Ok(copy)
    }
}

impl Drop for PrivateCopy {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn read_file(p: &Path, what: &str) -> Result<Vec<u8>, Refusal> {
    entropa_core::key_read::read_regular(p)
        .map_err(|_| Refusal(format!("the {what} cannot be read")))
}

/// Run the set once and write the report; returns the report text.
pub fn run(o: &Options) -> Result<String, Refusal> {
    if o.out.exists() {
        return Err(Refusal::new(
            "a report already exists at that path; a sealed set is run once",
        ));
    }
    if std::fs::metadata(&o.file).is_ok_and(|m| m.len() > 32 * 1024 * 1024) {
        return Err(Refusal::new("the file is larger than 32 MiB"));
    }
    let set_bytes = read_file(&o.file, "set file")?;
    let set_sha = crate::sha256_hex(&set_bytes);
    if set_sha != o.sha.to_ascii_lowercase() {
        return Err(Refusal::new(
            "the sha256 of the file is not the given one; nothing was parsed",
        ));
    }
    let set = set::parse(&set_bytes)?;
    let meta =
        std::fs::metadata(&o.target).map_err(|_| Refusal::new("the target does not exist"))?;
    if !meta.is_file() || !crate::wrap::is_executable(&meta, &o.target) {
        return Err(Refusal::new("the target is not an executable file"));
    }
    // read the target once, hash those bytes, and run every case from a private copy of exactly those bytes: a file rewritten or
    // replaced at the target's path during the run does not answer any case
    let target_bytes = read_file(&o.target, "target")?;
    let target_sha = crate::sha256_hex(&target_bytes);
    let pinned = PrivateCopy::new(&o.target, &target_bytes)?;
    let runner_path = match &o.runner {
        Some(p) => p.clone(),
        None => {
            std::env::current_exe().map_err(|_| Refusal::new("the runner cannot be located"))?
        }
    };
    let runner_sha = crate::sha256_hex(&read_file(&runner_path, "runner")?);
    let (fc, fc_sha): (Option<Forecast>, Option<String>) = match &o.forecast {
        None => (None, None),
        Some(p) => {
            let b = read_file(p, "forecast file")?;
            let f = forecast::parse(&b)?;
            for m in &f.metrics {
                if let Some(class) = m
                    .name
                    .strip_prefix("class:")
                    .and_then(|r| r.strip_suffix(":failed_rate"))
                {
                    if !set.cases.iter().any(|c| c.class == class) {
                        return Err(Refusal::new(
                            "the forecast names a class that is not in the set",
                        ));
                    }
                }
            }
            (Some(f), Some(crate::sha256_hex(&b)))
        }
    };
    let info = match (&o.prereg, o.no_prereg) {
        (Some(_), true) => return Err(Refusal::new("a pre-registration and --no-prereg were both given")),
        (None, false) => return Err(Refusal::new("no pre-registration: give one, or state --no-prereg (the report will say the run was unregistered)")),
        (None, true) => PreregInfo::None,
        (Some((path, pubkey)), false) => {
            let fsha = fc_sha.clone().ok_or_else(|| Refusal::new("a pre-registration needs the forecast file it committed to"))?;
            let text = String::from_utf8(read_file(path, "pre-registration")?).map_err(|_| Refusal::new("the pre-registration is not text"))?;
            let (stage, h) = prereg::verify(&text, pubkey)?;
            let want = prereg::Hashes { set: set_sha.clone(), forecast: fsha, runner: runner_sha.clone(), target: target_sha.clone() };
            if h != want {
                return Err(Refusal::new("the pre-registration does not match the set, forecast, runner and target of this run"));
            }
            let anchored = match &o.anchor_ledger {
                None => false,
                Some(dir) if !dir.is_dir() => return Err(Refusal::new("the anchor ledger directory does not exist")),
                Some(dir) => crate::anchor::check(dir, &text),
            };
            PreregInfo::Matched { stage, anchored }
        }
    };
    let outcomes: Vec<target::Outcome> = set
        .cases
        .iter()
        .map(|c| target::run_case(&pinned.path, &o.args, c))
        .collect();
    let hashes = report::Hashes {
        set: set_sha,
        runner: runner_sha,
        target: target_sha,
        forecast: fc_sha,
    };
    let v = report::build(&set, &outcomes, &hashes, fc.as_ref(), &info);
    let text = serde_json::to_string_pretty(&v)
        .map_err(|_| Refusal::new("the report could not be written"))?
        + "\n";
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&o.out)
        .map_err(|_| {
            Refusal::new("a report already exists at that path; a sealed set is run once")
        })?;
    f.write_all(text.as_bytes())
        .map_err(|_| Refusal::new("the report could not be written"))?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::PrivateCopy;

    /// Runs in one process may start at the same clock reading; each still gets its own private copy.
    #[test]
    fn pc1_private_copies_made_at_the_same_moment_all_succeed() {
        let target = std::path::Path::new("guard");
        let start = std::sync::Arc::new(std::sync::Barrier::new(16));
        let threads: Vec<_> = (0..16)
            .map(|_| {
                let start = start.clone();
                std::thread::spawn(move || {
                    (0..3000)
                        .filter(|_| {
                            start.wait();
                            PrivateCopy::new(target, b"x").is_err()
                        })
                        .count()
                })
            })
            .collect();
        let failed: usize = threads.into_iter().map(|t| t.join().unwrap()).sum();
        assert_eq!(failed, 0, "copies refused");
    }
}
