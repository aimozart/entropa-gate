//! A supervised child process behind the advisory detector slot (first slice: no model, a fake child in the tests).
//!
//! The supervisor owns every limit: the deadline (the child and its process group are killed and the child is reaped when the budget runs out), the request size, the reply
//! size and form, and the child's resident memory. There is one worker; a call that finds it busy returns `error busy` at once and never
//! waits. Outcomes are closed codes, never text from the payload or the child.
//!
//! The wire: the supervisor writes a request frame (4-byte big-endian length, then the bytes) to the child's stdin; the child writes a
//! reply frame of the same shape to its stdout whose body is a decimal score from 0 to 1000 (at most 4 bytes). The child's stderr is
//! discarded, its environment is empty and its working directory is the configured one.
//!
//! Not enforced by this slice (stated plainly): the child is not cut off from the network (no namespace or sandbox: that needs code this
//! workspace forbids, or an outside tool); a helper process that leaves the child's group is not stopped with it; the memory cap is read for the
//! child alone, not for its helpers; a reply byte that arrives only after the next request was sent counts as part of its answer; the memory cap is sampled every few milliseconds, so a spike between two samples can exceed it
//! briefly; there is no CPU cap other than the deadline. Off Linux the memory cap cannot be read, so the supervisor refuses to start.
use entropa_egress::policy::DetectorPin;
use entropa_tiers::detector::{Detector, DetectorOutcome, ModelFile};
use entropa_tokens::Tier;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc::{self, Sender};
use std::sync::{Mutex, TryLockError};
use std::time::{Duration, Instant};

/// The largest reply body: "1000".
const MAX_REPLY_BYTES: u32 = 4;
/// How often the supervisor samples the child's memory while it waits.
const POLL: Duration = Duration::from_millis(5);
/// How many memory samples in a row may fail before the child is stopped.
const BLIND_SAMPLES: u32 = 3;

/// The limits the supervisor enforces.
#[derive(Debug, Clone)]
pub struct Limits {
    /// The largest request sent to the child; a larger one is `error too_large` and no child sees it.
    pub max_request_bytes: usize,
    /// The child's resident memory cap; above it, or when the figure cannot be read, the child is killed and the outcome is `error memory`.
    /// Only the child itself is measured, not a process it starts.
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

/// What was read from the child's stdout.
enum Reply {
    /// A whole frame within the size cap.
    Frame(Vec<u8>),
    /// A frame over the size cap, or one cut short.
    Bad,
    /// The stream ended between frames (the child exited).
    Eof,
}

/// One running child, with a writer thread (so a child that stops reading cannot block the caller).
struct Worker {
    child: Child,
    to_child: Sender<Vec<u8>>,
    stdout: ChildStdout,
    /// The reply being read.
    frame: Partial,
    /// Memory samples in a row that could not be read.
    blind: u32,
}
impl Worker {
    fn spawn(cfg: &Config, program_sha256: Option<&str>) -> Result<Worker, &'static str> {
        // pinned: open the program, hash the bytes read through that open file, and execute that same open file by its descriptor
        // (/proc/self/fd/N), so a path or link swapped after the check does not change what runs; without /proc the start fails
        // (spawn) and never falls back to the path
        let held = match program_sha256 {
            Some(pin) => Some(open_pinned(&cfg.program, pin)?),
            None => None,
        };
        let program: PathBuf = match &held {
            Some(f) => fd_path(f)?,
            None => cfg.program.clone(),
        };
        let mut cmd = Command::new(&program);
        os::own_group(&mut cmd);
        let mut child = cmd
            .args(&cfg.args)
            .env_clear()
            .current_dir(&cfg.work_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "spawn")?;
        drop(held);
        let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            os::kill_group(&child);
            let _ = child.kill();
            let _ = child.wait();
            return Err("spawn");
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
        Ok(Worker {
            child,
            to_child,
            stdout,
            frame: Partial::default(),
            blind: 0,
        })
    }
    /// What the child has written so far, waiting for it up to `wait`. None: no whole reply yet. Only the bytes of one reply are
    /// taken from the pipe; a child that writes more is stopped by its full pipe instead of filling our memory.
    fn reply(&mut self, wait: Duration) -> Option<Reply> {
        let mut wait = wait;
        while os::readable(&self.stdout, wait) {
            let r = self.frame.step(&mut self.stdout);
            if r.is_some() {
                return r;
            }
            wait = Duration::ZERO;
        }
        None
    }
    /// Whether the child must be stopped for its memory: over the cap, or with a figure that cannot be read. A child that is just
    /// ending has no figure for a moment, so that is `crash` when it has ended and `memory` only when several samples in a row fail.
    fn over_memory(&mut self, cap: u64) -> Option<&'static str> {
        match rss_bytes(self.child.id()) {
            Some(b) => {
                self.blind = 0;
                (b > cap).then_some("memory")
            }
            None => {
                self.blind += 1;
                if self.ended() {
                    return Some("crash");
                }
                (self.blind >= BLIND_SAMPLES).then_some("memory")
            }
        }
    }
    /// Whether the child has ended and waits to be reaped (it is not reaped here: its process id must stay taken until its group is
    /// stopped).
    fn ended(&self) -> bool {
        std::fs::read_to_string(format!("/proc/{}/stat", self.child.id())).is_ok_and(|s| {
            s.rsplit(')')
                .next()
                .is_some_and(|r| r.trim_start().starts_with(['Z', 'X']))
        })
    }
    /// Kill the child's whole process group, then reap the child. The group first: until the child is reaped, no other process can get
    /// its id. The writer thread ends on its own: the pipe closes with the group.
    fn kill(mut self) {
        os::kill_group(&self.child);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Open the program and check the sha256 of the bytes read through that open file: `program_unreadable` when it cannot be opened or
/// read as a regular file, `program_mismatch` when the bytes do not hash to the pin.
fn open_pinned(path: &Path, pin: &str) -> Result<std::fs::File, &'static str> {
    use sha2::{Digest, Sha256};
    // asked before it is opened too: opening a named pipe that nobody writes to waits for ever
    if !std::fs::metadata(path).is_ok_and(|m| m.is_file()) {
        return Err("program_unreadable");
    }
    let mut f = std::fs::File::open(path).map_err(|_| "program_unreadable")?;
    if !f.metadata().map_err(|_| "program_unreadable")?.is_file() {
        return Err("program_unreadable");
    }
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h).map_err(|_| "program_unreadable")?;
    if hex::encode(h.finalize()) != pin {
        return Err("program_mismatch");
    }
    Ok(f)
}

/// The path that names an open file through its descriptor, in the process that uses it (Unix).
#[cfg(unix)]
fn fd_path(f: &std::fs::File) -> Result<PathBuf, &'static str> {
    use std::os::unix::io::AsRawFd;
    Ok(PathBuf::from(format!("/proc/self/fd/{}", f.as_raw_fd())))
}
/// Other platforms: no descriptor path, so a pinned program is not started.
#[cfg(not(unix))]
fn fd_path(_f: &std::fs::File) -> Result<PathBuf, &'static str> {
    Err("unsupported")
}

/// The few system calls the supervisor needs beyond std, through safe wrappers.
#[cfg(unix)]
mod os {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    use rustix::process::{kill_process_group, Pid, Signal};
    use std::process::{Child, ChildStdout, Command};
    use std::time::Duration;

    /// The child leads a process group of its own, and what it starts joins that group.
    #[cfg(unix)]
    pub fn own_group(cmd: &mut Command) {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    /// Kill every process in the child's group. The child must not be reaped yet.
    pub fn kill_group(child: &Child) {
        let _ = kill_process_group(Pid::from_child(child), Signal::KILL);
    }
    /// Whether a read would return at once (bytes, or the end of the stream), waiting up to `wait` for it.
    pub fn readable(out: &ChildStdout, wait: Duration) -> bool {
        let wait = Timespec::try_from(wait).unwrap_or_default();
        let mut fds = [PollFd::new(out, PollFlags::IN)];
        matches!(poll(&mut fds, Some(&wait)), Ok(n) if n > 0)
    }
}
/// Elsewhere no supervisor is made (see `Supervisor::make`), so none of this is reached.
#[cfg(not(unix))]
mod os {
    use std::process::{Child, ChildStdout, Command};
    pub fn own_group(_: &mut Command) {}
    pub fn kill_group(_: &Child) {}
    pub fn readable(_: &ChildStdout, _: std::time::Duration) -> bool {
        false
    }
}

/// The bytes of a frame that is not whole yet.
#[derive(Default)]
struct Partial(Vec<u8>);
impl Partial {
    /// Read once, and never past the end of this frame or more than the cap allows. None: the frame is not whole yet.
    fn step(&mut self, r: &mut impl Read) -> Option<Reply> {
        let Some(want) = self.want() else {
            return Some(Reply::Bad);
        };
        let mut buf = [0u8; 4 + MAX_REPLY_BYTES as usize];
        match r.read(&mut buf[..want - self.0.len()]) {
            Ok(0) if self.0.is_empty() => return Some(Reply::Eof),
            Ok(0) | Err(_) => return Some(Reply::Bad),
            Ok(n) => self.0.extend_from_slice(&buf[..n]),
        }
        match self.want() {
            None => Some(Reply::Bad),
            Some(want) if self.0.len() >= 4 && self.0.len() == want => {
                let body = self.0.split_off(4);
                self.0.clear();
                Some(Reply::Frame(body))
            }
            Some(_) => None,
        }
    }
    /// The length the frame has as far as is known: its header, then header and body. None: over the cap.
    fn want(&self) -> Option<usize> {
        match self.0.first_chunk::<4>() {
            None => Some(4),
            Some(len) => {
                let len = u32::from_be_bytes(*len);
                (len <= MAX_REPLY_BYTES).then_some(4 + len as usize)
            }
        }
    }
}
/// Read one whole frame with the same steps the supervisor takes.
#[cfg(any(test, fuzzing))]
fn read_frame(r: &mut impl Read) -> Reply {
    let mut p = Partial::default();
    loop {
        if let Some(reply) = p.step(r) {
            return reply;
        }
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
    #[cfg(all(test, target_os = "linux"))]
    if tests::NO_MEMORY_FIGURE.with(std::cell::Cell::get) {
        return None;
    }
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
    program_sha256: Option<String>,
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
    /// TEST ONLY: a supervisor whose child program is NOT pinned. Not for product wiring: a product path must use [`Supervisor::pinned`].
    /// Off Linux it refuses (`unsupported`): the memory cap could not be enforced there.
    pub fn new(cfg: Config) -> Result<Supervisor, &'static str> {
        Supervisor::make(cfg, None)
    }
    /// A supervisor whose child program must hash to `program_sha256` (64 lower-case hex) before every start; the child runs from the
    /// open file that was hashed. A malformed pin is refused (`bad_pin`). Off Linux it refuses (`unsupported`).
    /// Replace the program by renaming a finished file over it, never by writing it in place: while anybody holds it open for writing,
    /// a start fails (`spawn`) and that call has no score; the next call tries again.
    pub fn pinned(cfg: Config, program_sha256: &str) -> Result<Supervisor, &'static str> {
        let ok = program_sha256.len() == 64
            && program_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !ok {
            return Err("bad_pin");
        }
        Supervisor::make(cfg, Some(program_sha256.to_string()))
    }
    fn make(cfg: Config, program_sha256: Option<String>) -> Result<Supervisor, &'static str> {
        if !cfg!(target_os = "linux") {
            return Err("unsupported");
        }
        Ok(Supervisor {
            cfg,
            program_sha256,
            slot: Mutex::new(None),
        })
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
            match Worker::spawn(&self.cfg, self.program_sha256.as_deref()) {
                Ok(w) => *slot = Some(w),
                Err(code) => return DetectorOutcome::Error(code),
            }
        }
        let Some(w) = slot.as_mut() else {
            return DetectorOutcome::Error("spawn");
        };
        // any byte nobody asked for: the child does not follow the wire, so it is replaced before it sees the request
        match w.reply(Duration::ZERO) {
            None if w.frame.0.is_empty() => {}
            Some(Reply::Eof) => return fail(slot, "crash"),
            _ => return fail(slot, "bad_frame"),
        }
        let mut frame = Vec::with_capacity(payload.len() + 4);
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(payload);
        if w.to_child.send(frame).is_err() {
            return fail(slot, "crash");
        }
        loop {
            let left = budget.saturating_sub(start.elapsed());
            if left.is_zero() {
                kill(slot);
                return DetectorOutcome::Timeout {
                    latency_ms: millis(start.elapsed()),
                };
            }
            let Some(w) = slot.as_mut() else {
                return DetectorOutcome::Error("crash");
            };
            match w.reply(left.min(POLL)) {
                Some(Reply::Frame(b)) => match parse_score(&b) {
                    Some(score_milli) => {
                        return DetectorOutcome::Scored {
                            score_milli,
                            latency_ms: millis(start.elapsed()),
                        }
                    }
                    None => return fail(slot, "bad_frame"),
                },
                Some(Reply::Bad) => return fail(slot, "bad_frame"),
                Some(Reply::Eof) => return fail(slot, "crash"),
                None => {
                    if let Some(code) = w.over_memory(self.cfg.limits.max_rss_bytes) {
                        return fail(slot, code);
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
    /// TEST ONLY: the child program is NOT pinned. Not for product wiring: a product path must use [`SupervisedDetector::pinned`].
    /// Loads the model file under its pin and makes the supervisor.
    pub fn new(
        cfg: Config,
        model_path: &Path,
        pin: &DetectorPin,
    ) -> Result<SupervisedDetector, &'static str> {
        SupervisedDetector::make(cfg, model_path, pin, None)
    }
    /// Load the model file under its pin and make a supervisor whose child program must hash to `program_sha256` before every start
    /// (see [`Supervisor::pinned`]). The pin lives in the caller's configuration: the signed policy's detector pin does not carry it yet.
    pub fn pinned(
        cfg: Config,
        model_path: &Path,
        pin: &DetectorPin,
        program_sha256: &str,
    ) -> Result<SupervisedDetector, &'static str> {
        SupervisedDetector::make(cfg, model_path, pin, Some(program_sha256))
    }
    /// The detector of a verified pack of one chain stage (more is refused; the stage's threshold and band are not applied): its model, which must be the model the policy pins, and its child program,
    /// pinned to the program hash of the signed manifest.
    pub fn from_pack(
        mut cfg: Config,
        pack: &entropa_pack::Pack,
        pin: &DetectorPin,
    ) -> Result<SupervisedDetector, &'static str> {
        // one model is run: a signed chain of several stages is refused rather than run in part
        if pack.chain.len() != 1 {
            return Err("pack_chain_unsupported");
        }
        let model = pack
            .chain
            .first()
            .and_then(|s| pack.components.iter().find(|c| c.id == s.component))
            .ok_or("pack_no_stage")?;
        if model.sha256 != pin.sha256 {
            return Err("pack_model_unpinned");
        }
        cfg.program = pack.dir.join(&pack.program);
        SupervisedDetector::make(
            cfg,
            &pack.dir.join(&model.file),
            pin,
            Some(&pack.program_sha256),
        )
    }
    fn make(
        mut cfg: Config,
        model_path: &Path,
        pin: &DetectorPin,
        program_sha256: Option<&str>,
    ) -> Result<SupervisedDetector, &'static str> {
        use entropa_tiers::detector::LoadError;
        let model = ModelFile::load(model_path, pin).map_err(|e| match e {
            LoadError::Missing => "model_missing",
            LoadError::WrongHash => "model_wrong_hash",
            LoadError::Unreadable => "model_unreadable",
            LoadError::TooLarge => "model_too_large",
        })?;
        // the child is told where the checked file is; it must check the hash again on what it maps (the fake child does not)
        cfg.args.push(model_path.to_string_lossy().into_owned());
        let sup = match program_sha256 {
            Some(p) => Supervisor::pinned(cfg, p)?,
            None => Supervisor::make(cfg, None)?,
        };
        Ok(SupervisedDetector { sup, model })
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

#[cfg(test)]
mod props {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::{parse_score, read_frame, Reply, MAX_REPLY_BYTES};
    use proptest::prelude::*;

    /// PR-time cases; set H1_CASES for a larger run.
    fn cases() -> u32 {
        std::env::var("H1_CASES")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(256)
    }

    /// A reader that counts every byte handed out, and hands them out in small random pieces.
    struct Counting<'a> {
        data: &'a [u8],
        pos: usize,
        step: usize,
    }
    impl std::io::Read for Counting<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.step).min(self.data.len() - self.pos);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(cases()))]

        /// Any bytes, delivered in any piece size: one frame read never panics and never takes more than the 4-byte header plus the cap.
        #[test]
        fn p_a1_the_frame_reader_never_reads_past_the_cap(data in proptest::collection::vec(any::<u8>(), 0..64), step in 1usize..9) {
            let mut r = Counting { data: &data, pos: 0, step };
            let got = read_frame(&mut r);
            prop_assert!(r.pos <= 4 + MAX_REPLY_BYTES as usize);
            match got {
                Reply::Frame(b) => {
                    let len = u32::from_be_bytes(data[..4].try_into().unwrap());
                    prop_assert!(len <= MAX_REPLY_BYTES);
                    prop_assert_eq!(b.as_slice(), &data[4..4 + len as usize]);
                }
                Reply::Eof => prop_assert!(data.is_empty()),
                Reply::Bad => prop_assert!(!data.is_empty()),
            }
        }

        /// A well-formed frame of up to 4 bytes followed by anything is read exactly, and nothing after it is consumed.
        #[test]
        fn p_a2_a_whole_frame_is_read_exactly(body in proptest::collection::vec(any::<u8>(), 0..=4), rest in proptest::collection::vec(any::<u8>(), 0..16), step in 1usize..9) {
            let mut data = (body.len() as u32).to_be_bytes().to_vec();
            data.extend_from_slice(&body);
            let whole = data.len();
            data.extend_from_slice(&rest);
            let mut r = Counting { data: &data, pos: 0, step };
            match read_frame(&mut r) {
                Reply::Frame(b) => prop_assert_eq!(b, body),
                _ => prop_assert!(false, "a whole frame was not read"),
            }
            prop_assert_eq!(r.pos, whole);
        }

        /// A frame cut anywhere before its end is Bad (or Eof when nothing came at all).
        #[test]
        fn p_a3_a_truncated_frame_is_bad(body in proptest::collection::vec(any::<u8>(), 1..=4), cut_seed in any::<usize>()) {
            let mut data = (body.len() as u32).to_be_bytes().to_vec();
            data.extend_from_slice(&body);
            let cut = cut_seed % data.len();
            let mut r = Counting { data: &data[..cut], pos: 0, step: 3 };
            let got = read_frame(&mut r);
            if cut == 0 {
                prop_assert!(matches!(got, Reply::Eof));
            } else {
                prop_assert!(matches!(got, Reply::Bad));
            }
        }

        /// The score parser accepts exactly the plain decimal numbers 0..=1000 and nothing else.
        #[test]
        fn p_a4_only_decimal_digits_from_0_to_1000_are_a_score(b in proptest::collection::vec(any::<u8>(), 0..6)) {
            let want = if !b.is_empty() && b.iter().all(u8::is_ascii_digit) {
                std::str::from_utf8(&b).unwrap().parse::<u32>().ok().filter(|v| *v <= 1000).map(|v| v as u16)
            } else {
                None
            };
            prop_assert_eq!(parse_score(&b), want);
        }

        #[test]
        fn p_a5_every_score_from_0_to_1000_round_trips(v in 0u16..=1000) {
            prop_assert_eq!(parse_score(v.to_string().as_bytes()), Some(v));
        }
    }
}

// Linux only: the supervisor starts nowhere else
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    thread_local! {
        pub(super) static NO_MEMORY_FIGURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    #[test]
    fn a_running_child_whose_memory_cannot_be_read_is_stopped_before_the_budget_ends() {
        let s = Supervisor::new(Config {
            program: "/bin/sleep".into(),
            args: vec!["300".into()],
            work_dir: std::env::temp_dir(),
            limits: Limits::default(),
        })
        .unwrap();
        NO_MEMORY_FIGURE.with(|n| n.set(true));
        let t = Instant::now();
        let o = s.score(Tier::T2, b"x", 1500);
        assert_eq!(o, DetectorOutcome::Error("memory"));
        assert!(t.elapsed() < Duration::from_millis(1000));
        assert_eq!(s.worker_pid(), None);
    }
}

/// For the fuzz target only (`cargo fuzz` sets this cfg): no other build has it.
#[cfg(fuzzing)]
#[doc(hidden)]
pub fn fuzz_child_output(data: &[u8]) {
    let mut r = data;
    while let Reply::Frame(body) = read_frame(&mut r) {
        let _ = parse_score(&body);
    }
}
