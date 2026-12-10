//! A supervised child process behind the advisory detector slot (first slice: no model, a fake child in the tests).
//!
//! The supervisor owns every limit: the deadline (the child is killed and reaped when the budget runs out), the request size, the reply
//! size and form, and the child's resident memory. There is one worker; a call that finds it busy returns `error busy` at once and never
//! waits. Outcomes are closed codes, never text from the payload or the child.
//!
//! The wire: the supervisor writes a request frame (4-byte big-endian length, then the bytes) to the child's stdin; the child writes a
//! reply frame of the same shape to its stdout whose body is a decimal score from 0 to 1000 (at most 4 bytes). The child's stderr is
//! discarded, its environment is empty and its working directory is the configured one.
//!
//! Not enforced by this slice (stated plainly): the child is not cut off from the network (no namespace or sandbox: that needs code this
//! workspace forbids, or an outside tool); the memory cap is sampled every few milliseconds, so a spike between two samples can exceed it
//! briefly; there is no CPU cap other than the deadline. Off Linux the memory cap cannot be read, so the supervisor refuses to start.
use entropa_egress::policy::DetectorPin;
use entropa_tiers::detector::{Detector, DetectorOutcome, ModelFile};
use entropa_tokens::Tier;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::{Mutex, TryLockError};
use std::time::{Duration, Instant};

/// The largest reply body: "1000".
const MAX_REPLY_BYTES: u32 = 4;
/// How often the supervisor samples the child's memory while it waits.
const POLL: Duration = Duration::from_millis(5);

/// The limits the supervisor enforces.
#[derive(Debug, Clone)]
pub struct Limits {
    /// The largest request sent to the child; a larger one is `error too_large` and no child sees it.
    pub max_request_bytes: usize,
    /// The child's resident memory cap; above it the child is killed and the outcome is `error memory`.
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
    /// The program (a full path: the child gets no PATH).
    pub program: PathBuf,
    /// Its arguments.
    pub args: Vec<String>,
    /// Its working directory.
    pub work_dir: PathBuf,
    /// The limits.
    pub limits: Limits,
}

/// What the reader thread saw on the child's stdout.
enum Reply {
    /// A whole frame within the size cap.
    Frame(Vec<u8>),
    /// A frame over the size cap, or one cut short.
    Bad,
    /// The stream ended between frames (the child exited).
    Eof,
}

/// One running child, with a writer thread (so a child that stops reading cannot block the caller) and a reader thread.
struct Worker {
    child: Child,
    to_child: Sender<Vec<u8>>,
    from_child: Receiver<Reply>,
}
impl Worker {
    fn spawn(cfg: &Config) -> Option<Worker> {
        let mut child = Command::new(&cfg.program)
            .args(&cfg.args)
            .env_clear()
            .current_dir(&cfg.work_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let (Some(mut stdin), Some(mut stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        };
        let (to_child, requests) = mpsc::channel::<Vec<u8>>();
        std::thread::spawn(move || {
            for frame in requests {
                if stdin
                    .write_all(&frame)
                    .and_then(|()| stdin.flush())
                    .is_err()
                {
                    return;
                }
            }
        });
        let (replies, from_child) = mpsc::channel();
        std::thread::spawn(move || loop {
            let r = read_frame(&mut stdout);
            let stop = !matches!(r, Reply::Frame(_));
            if replies.send(r).is_err() || stop {
                return;
            }
        });
        Some(Worker {
            child,
            to_child,
            from_child,
        })
    }
    /// Kill and reap. The threads end on their own: the pipes close with the child.
    fn kill(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Read one frame; never reads more than the cap allows.
fn read_frame(r: &mut impl Read) -> Reply {
    let mut len = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        match r.read(&mut len[got..]) {
            Ok(0) if got == 0 => return Reply::Eof,
            Ok(0) | Err(_) => return Reply::Bad,
            Ok(n) => got += n,
        }
    }
    let len = u32::from_be_bytes(len);
    if len > MAX_REPLY_BYTES {
        return Reply::Bad;
    }
    let mut body = vec![0u8; len as usize];
    match r.read_exact(&mut body) {
        Ok(()) => Reply::Frame(body),
        Err(_) => Reply::Bad,
    }
}

/// A score from 0 to 1000 written as plain decimal digits, or nothing.
fn parse_score(b: &[u8]) -> Option<u16> {
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(b)
        .ok()?
        .parse::<u16>()
        .ok()
        .filter(|s| *s <= 1000)
}

/// The child's resident memory in bytes, from /proc (Linux). None when it cannot be read.
fn rss_bytes(pid: u32) -> Option<u64> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let kb = s
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))?
        .trim()
        .strip_suffix("kB")?
        .trim()
        .parse::<u64>()
        .ok()?;
    Some(kb * 1024)
}

fn millis(d: Duration) -> u32 {
    u32::try_from(d.as_millis()).unwrap_or(u32::MAX)
}

/// The supervisor: one worker, started on first use and after every kill.
pub struct Supervisor {
    cfg: Config,
    slot: Mutex<Option<Worker>>,
}
impl std::fmt::Debug for Supervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Supervisor")
            .field("program", &self.cfg.program)
            .finish_non_exhaustive()
    }
}
impl Supervisor {
    /// Make a supervisor. Off Linux it refuses (`unsupported`): the memory cap could not be enforced there.
    pub fn new(cfg: Config) -> Result<Supervisor, &'static str> {
        if !cfg!(target_os = "linux") {
            return Err("unsupported");
        }
        Ok(Supervisor {
            cfg,
            slot: Mutex::new(None),
        })
    }
    /// RED: interface only, no check yet.
    pub fn pinned(cfg: Config, program_sha256: &str) -> Result<Supervisor, &'static str> {
        let _ = program_sha256;
        Supervisor::new(cfg)
    }
    /// The live worker's process id, if one is running and idle.
    pub fn worker_pid(&self) -> Option<u32> {
        match self.slot.try_lock() {
            Ok(g) => g.as_ref().map(|w| w.child.id()),
            Err(_) => None,
        }
    }

    fn run(
        &self,
        slot: &mut Option<Worker>,
        payload: &[u8],
        budget: Duration,
        start: Instant,
    ) -> DetectorOutcome {
        let Ok(len) = u32::try_from(payload.len()) else {
            return DetectorOutcome::Error("too_large");
        };
        if slot.is_none() {
            *slot = Worker::spawn(&self.cfg);
        }
        let Some(w) = slot.as_ref() else {
            return DetectorOutcome::Error("spawn");
        };
        // a reply nobody asked for: the child does not follow the wire, so it is replaced
        match w.from_child.try_recv() {
            Err(TryRecvError::Empty) => {}
            Ok(Reply::Eof) | Err(TryRecvError::Disconnected) => return fail(slot, "crash"),
            Ok(_) => return fail(slot, "bad_frame"),
        }
        let mut frame = Vec::with_capacity(payload.len() + 4);
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(payload);
        if w.to_child.send(frame).is_err() {
            return fail(slot, "crash");
        }
        let pid = w.child.id();
        loop {
            let left = budget.saturating_sub(start.elapsed());
            if left.is_zero() {
                kill(slot);
                return DetectorOutcome::Timeout {
                    latency_ms: millis(start.elapsed()),
                };
            }
            let got = match slot.as_ref() {
                Some(w) => w.from_child.recv_timeout(left.min(POLL)),
                None => return DetectorOutcome::Error("crash"),
            };
            match got {
                Ok(Reply::Frame(b)) => match parse_score(&b) {
                    Some(score_milli) => {
                        return DetectorOutcome::Scored {
                            score_milli,
                            latency_ms: millis(start.elapsed()),
                        }
                    }
                    None => return fail(slot, "bad_frame"),
                },
                Ok(Reply::Bad) => return fail(slot, "bad_frame"),
                Ok(Reply::Eof) | Err(RecvTimeoutError::Disconnected) => return fail(slot, "crash"),
                Err(RecvTimeoutError::Timeout) => {
                    if rss_bytes(pid).is_some_and(|b| b > self.cfg.limits.max_rss_bytes) {
                        return fail(slot, "memory");
                    }
                }
            }
        }
    }
}

fn kill(slot: &mut Option<Worker>) {
    if let Some(w) = slot.take() {
        w.kill();
    }
}

fn fail(slot: &mut Option<Worker>, code: &'static str) -> DetectorOutcome {
    kill(slot);
    DetectorOutcome::Error(code)
}

impl Detector for Supervisor {
    fn score(&self, _tier: Tier, payload: &[u8], budget_ms: u32) -> DetectorOutcome {
        let start = Instant::now();
        if payload.len() > self.cfg.limits.max_request_bytes {
            return DetectorOutcome::Error("too_large");
        }
        let mut guard = match self.slot.try_lock() {
            Ok(g) => g,
            Err(TryLockError::WouldBlock) => return DetectorOutcome::Error("busy"),
            // a caller panicked while holding the worker: drop that worker and go on with a fresh one
            Err(TryLockError::Poisoned(p)) => {
                let mut g = p.into_inner();
                kill(&mut g);
                g
            }
        };
        self.run(
            &mut guard,
            payload,
            Duration::from_millis(u64::from(budget_ms)),
            start,
        )
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        let slot = match self.slot.get_mut() {
            Ok(s) => s,
            Err(p) => p.into_inner(),
        };
        kill(slot);
    }
}

/// The supervised child as the gate's advisory detector: it holds the model file (already checked against its pin) and the supervisor.
/// The gate asks it only on tiers whose signed policy pins this model (`Gate::decide_advised`); a model file that does not match its pin is
/// refused here, before any child exists.
#[derive(Debug)]
pub struct SupervisedDetector {
    sup: Supervisor,
    model: ModelFile,
}
impl SupervisedDetector {
    /// Load the model file under its pin and make the supervisor.
    pub fn new(
        mut cfg: Config,
        model_path: &Path,
        pin: &DetectorPin,
    ) -> Result<SupervisedDetector, &'static str> {
        use entropa_tiers::detector::LoadError;
        let model = ModelFile::load(model_path, pin).map_err(|e| match e {
            LoadError::Missing => "model_missing",
            LoadError::WrongHash => "model_wrong_hash",
            LoadError::Unreadable => "model_unreadable",
        })?;
        // the child is told where the checked file is; it must check the hash again on what it maps (the fake child does not)
        cfg.args.push(model_path.to_string_lossy().into_owned());
        Ok(SupervisedDetector {
            sup: Supervisor::new(cfg)?,
            model,
        })
    }
    /// The model file, for `decide_advised`.
    pub fn model(&self) -> &ModelFile {
        &self.model
    }
    /// The live worker's process id, if one is running and idle.
    pub fn worker_pid(&self) -> Option<u32> {
        self.sup.worker_pid()
    }
}
impl Detector for SupervisedDetector {
    fn score(&self, tier: Tier, payload: &[u8], budget_ms: u32) -> DetectorOutcome {
        self.sup.score(tier, payload, budget_ms)
    }
}
