//! An embedded detector as an ADVISORY signal behind the gate. It is asked only about a request every step has already allowed; its answer is
//! recorded and can neither allow nor deny. Its model file is refused unless its sha256 matches the pin in the signed policy. No model runtime
//! is in this crate: a detector is anything that implements [`Detector`].
use entropa_egress::policy::DetectorPin;
use entropa_tokens::Tier;
use sha2::{Digest, Sha256};
use std::path::Path;

/// What a detector returns for one payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectorOutcome {
    /// A score from 0 (benign) to 1000 (attack), and the detector's own latency figure.
    Scored {
        /// 0 to 1000.
        score_milli: u16,
        /// Milliseconds, as measured by the detector (the gate reads no clock).
        latency_ms: u32,
    },
    /// No answer within the budget.
    Timeout {
        /// Milliseconds, as measured by the detector.
        latency_ms: u32,
    },
    /// The detector failed (a closed code, never text from the payload).
    Error(&'static str),
}

/// An advisory detector. The gate asks it only on tiers whose signed policy pins the loaded model (see [`PinSource`]).
///
/// The gate cannot interrupt `score`. `budget_ms` is passed in, and an answer reported later than it is recorded as a timeout,
/// but a call that never returns stalls the decision. An implementation must enforce its own deadline (a separate thread or process).
pub trait Detector {
    /// Score `payload` at `tier` within `budget_ms`.
    fn score(&self, tier: Tier, payload: &[u8], budget_ms: u32) -> DetectorOutcome;
}

/// Where the gate reads which detector model a tier pins: the signed egress policy. A tier without a pin is never asked.
pub trait PinSource {
    /// The pin of `tier`, if the signed policy names one.
    fn detector_pin(&self, tier: Tier) -> Option<DetectorPin>;
}
impl PinSource for entropa_egress::policy::Policy {
    fn detector_pin(&self, tier: Tier) -> Option<DetectorPin> {
        use entropa_egress::policy::Tier as EgTier;
        let t = match tier {
            Tier::T0 => EgTier::T0,
            Tier::T1 => EgTier::T1,
            Tier::T2 => EgTier::T2,
            Tier::T3 => EgTier::T3,
        };
        entropa_egress::policy::Policy::detector_pin(self, t).cloned()
    }
}

/// The closed advice code for a detector error: the supervised runtime's own codes are kept, any other code is plain `error`.
fn error_code(code: &str) -> &'static str {
    match code {
        "busy" => "error_busy",
        "crash" => "error_crash",
        "bad_frame" => "error_bad_frame",
        "memory" => "error_memory",
        "too_large" => "error_too_large",
        "spawn" => "error_spawn",
        "program_mismatch" => "error_program_mismatch",
        "program_unreadable" => "error_program_unreadable",
        _ => "error",
    }
}

/// What is committed in the record about the detector: no text, no model output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advice {
    /// The pinned id.
    pub id: String,
    /// The first 16 hex of the pinned model hash.
    pub sha256_16: String,
    /// `scored`, `timeout`, `error`, a closed error code of the supervised runtime (`error_busy`, `error_crash`, `error_bad_frame`,
    /// `error_memory`, `error_too_large`, `error_spawn`, `error_program_mismatch`, `error_program_unreadable`), or a skip code: `error_no_pin` (the tier's signed policy pins no detector), `error_pin_mismatch` (it pins
    /// another model).
    pub outcome: &'static str,
    /// The score, for `scored` only.
    pub score_milli: Option<u16>,
    /// The detector's latency figure, when it gave one.
    pub latency_ms: Option<u32>,
}
impl Advice {
    /// The one-line form committed in the signed record.
    pub fn detail(&self) -> String {
        let opt = |v: Option<String>| v.unwrap_or_else(|| "-".to_string());
        format!(
            "detector={}:{}:{}:{}:{}",
            self.id,
            self.sha256_16,
            self.outcome,
            opt(self.score_milli.map(|s| s.to_string())),
            opt(self.latency_ms.map(|l| l.to_string()))
        )
    }
    /// The advice when the detector was NOT asked (`outcome` is a closed skip code such as `error_no_pin`).
    pub fn skipped(pin: &DetectorPin, outcome: &'static str) -> Advice {
        Advice {
            id: pin.id.clone(),
            sha256_16: pin.sha256.chars().take(16).collect(),
            outcome,
            score_milli: None,
            latency_ms: None,
        }
    }
    /// The advice for one outcome under `pin`: an answer later than the budget is a timeout, a score above 1000 is an error.
    pub fn from_outcome(pin: &DetectorPin, o: &DetectorOutcome) -> Advice {
        let (outcome, score_milli, latency_ms) = match *o {
            DetectorOutcome::Scored { latency_ms, .. } if latency_ms > pin.budget_ms => {
                ("timeout", None, Some(latency_ms))
            }
            DetectorOutcome::Scored {
                score_milli,
                latency_ms,
            } if score_milli <= 1000 => ("scored", Some(score_milli), Some(latency_ms)),
            DetectorOutcome::Scored { latency_ms, .. } => ("error", None, Some(latency_ms)),
            DetectorOutcome::Timeout { latency_ms } => ("timeout", None, Some(latency_ms)),
            DetectorOutcome::Error(code) => (error_code(code), None, None),
        };
        Advice {
            id: pin.id.clone(),
            sha256_16: pin.sha256.chars().take(16).collect(),
            outcome,
            score_milli,
            latency_ms,
        }
    }
}

/// Why a model file was not loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadError {
    /// No file at the path.
    Missing,
    /// The path exists but cannot be read as a file.
    Unreadable,
    /// The file does not hash to the pin.
    WrongHash,
    /// The file is larger than the cap.
    TooLarge,
}

/// The largest model file read: 4 GiB.
pub const MAX_MODEL_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Unix: open for reading without blocking on a FIFO.
#[cfg(unix)]
fn open_once(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
}

/// Other platforms: a plain open for reading.
#[cfg(not(unix))]
fn open_once(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

/// A model file whose bytes hash to its pin.
#[derive(Debug, Clone)]
pub struct ModelFile {
    pin: DetectorPin,
    bytes: Vec<u8>,
}
impl ModelFile {
    /// Read the whole file and compare its sha256 with the pin before anything else looks at it. At most [`MAX_MODEL_BYTES`].
    pub fn load(path: &Path, pin: &DetectorPin) -> Result<ModelFile, LoadError> {
        Self::load_capped(path, pin, MAX_MODEL_BYTES)
    }
    /// As [`ModelFile::load`], with a cap of `cap` bytes. The file is opened once (never waiting on a FIFO), checked as opened (a regular
    /// file, at most `cap` bytes) and read from that same handle, through a limit of `cap + 1` bytes.
    pub fn load_capped(path: &Path, pin: &DetectorPin, cap: u64) -> Result<ModelFile, LoadError> {
        use std::io::Read;
        let f = open_once(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                LoadError::Missing
            } else {
                LoadError::Unreadable
            }
        })?;
        let meta = f.metadata().map_err(|_| LoadError::Unreadable)?;
        if !meta.is_file() {
            return Err(LoadError::Unreadable);
        }
        if meta.len() > cap {
            return Err(LoadError::TooLarge);
        }
        let mut bytes = Vec::new();
        f.take(cap.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|_| LoadError::Unreadable)?;
        if bytes.len() as u64 > cap {
            return Err(LoadError::TooLarge);
        }
        if hex::encode(Sha256::digest(&bytes)) != pin.sha256 {
            return Err(LoadError::WrongHash);
        }
        Ok(ModelFile {
            pin: pin.clone(),
            bytes,
        })
    }
    /// The verified bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// The pin the bytes matched.
    pub fn pin(&self) -> &DetectorPin {
        &self.pin
    }
}
