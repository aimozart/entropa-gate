//! The `mutate` and `fuzz` wrappers: they run ONLY a tool that is already installed (cargo-mutants, cargo-fuzz), refuse to start under 25 GB free, and cap memory at 6 GB when
//! systemd-run exists. They download and install nothing.
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const MIN_FREE_GB: u64 = 25;

/// Whether a file may be run: on Unix, any execute bit is set.
#[cfg(unix)]
pub(crate) fn is_executable(meta: &std::fs::Metadata, _path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

/// Whether a file may be run: elsewhere, a regular file named .exe, .cmd or .bat.
#[cfg(not(unix))]
pub(crate) fn is_executable(meta: &std::fs::Metadata, path: &std::path::Path) -> bool {
    meta.is_file()
        && path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| ["exe", "cmd", "bat"].contains(&e.to_ascii_lowercase().as_str()))
}

/// Find an executable on the PATH of this process.
fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(name))
        .find(|p| p.is_file() && std::fs::metadata(p).is_ok_and(|m| is_executable(&m, p)))
}

/// Free space on `/` in whole GB, from the portable POSIX form `df -Pk /` (GNU and BSD/macOS): the last line's fourth column is
/// the available space in 1024-byte blocks. Anything else (df missing or failing, fewer columns, not a number) is None, which the
/// caller refuses (fail closed).
fn free_gb() -> Option<u64> {
    let o = Command::new("df")
        .args(["-Pk", "/"])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !o.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&o.stdout);
    let kb: u64 = text
        .lines()
        .last()?
        .split_whitespace()
        .nth(3)?
        .parse()
        .ok()?;
    Some(kb / (1024 * 1024))
}

fn start(tool: &str, cargo_args: &[String], err: &mut dyn Write) -> i32 {
    if which(tool).is_none() || which("cargo").is_none() {
        let _ = writeln!(err, "refused: {tool} (with cargo) is not installed on this machine; entropa-check does not download or install tools");
        return 2;
    }
    match free_gb() {
        Some(g) if g >= MIN_FREE_GB => {}
        Some(g) => {
            let _ = writeln!(
                err,
                "refused: only {g} GB free on / (25 GB are needed to start)"
            );
            return 2;
        }
        None => {
            let _ = writeln!(
                err,
                "refused: the free disk space could not be read (25 GB are needed to start)"
            );
            return 2;
        }
    }
    let mut cmd = if which("systemd-run").is_some() {
        let mut c = Command::new("systemd-run");
        c.args([
            "--user",
            "--scope",
            "-q",
            "-p",
            "MemoryMax=6G",
            "-p",
            "MemorySwapMax=0",
            "cargo",
        ]);
        c
    } else {
        let _ = writeln!(
            err,
            "warning: no memory cap (systemd-run is not available here)"
        );
        Command::new("cargo")
    };
    cmd.args(cargo_args);
    match cmd.status() {
        Ok(s) if s.success() => 0,
        _ => 1,
    }
}

/// `mutate -- <cargo-mutants args>`.
pub fn mutate(args: &[String], err: &mut dyn Write) -> i32 {
    let mut a = vec!["mutants".to_string()];
    a.extend(args.iter().cloned());
    start("cargo-mutants", &a, err)
}

/// `fuzz TARGET SECONDS`.
pub fn fuzz(target: &str, seconds: u64, err: &mut dyn Write) -> i32 {
    let a = vec![
        "fuzz".to_string(),
        "run".to_string(),
        target.to_string(),
        "--".to_string(),
        format!("-max_total_time={seconds}"),
    ];
    start("cargo-fuzz", &a, err)
}
