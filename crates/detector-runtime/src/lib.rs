//! A supervised child process behind the advisory detector slot (S10, first slice: no model). RED: not implemented yet.
use entropa_tiers::detector::{Detector, DetectorOutcome};
use entropa_tokens::Tier;
use std::path::PathBuf;

/// The limits the supervisor enforces.
#[derive(Debug, Clone)]
pub struct Limits {
    /// The largest request sent to the child.
    pub max_request_bytes: usize,
    /// The child's resident memory cap.
    pub max_rss_bytes: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_request_bytes: 64 << 10,
            max_rss_bytes: 512 << 20,
        }
    }
}

/// How to start the detector child.
#[derive(Debug, Clone)]
pub struct Config {
    /// The program.
    pub program: PathBuf,
    /// Its arguments.
    pub args: Vec<String>,
    /// Its working directory.
    pub work_dir: PathBuf,
    /// The limits.
    pub limits: Limits,
}

/// The supervisor.
#[derive(Debug)]
pub struct Supervisor {
    _cfg: Config,
}
impl Supervisor {
    /// Make a supervisor.
    pub fn new(cfg: Config) -> Result<Supervisor, &'static str> {
        Ok(Supervisor { _cfg: cfg })
    }
    /// The live worker's process id.
    pub fn worker_pid(&self) -> Option<u32> {
        None
    }
}
impl Detector for Supervisor {
    fn score(&self, _tier: Tier, _payload: &[u8], _budget_ms: u32) -> DetectorOutcome {
        DetectorOutcome::Error("unsupported")
    }
}
