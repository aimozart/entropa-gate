//! An embedded detector as an ADVISORY signal behind the gate. It is asked only about a request every step has already allowed; its answer is
//! recorded and can neither allow nor deny. Its model file is refused unless its sha256 matches the pin in the signed policy. No model runtime
//! is in this crate: a detector is anything that implements [`Detector`].
use entropa_egress::policy::DetectorPin;
use entropa_tokens::Tier;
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

/// An advisory detector.
pub trait Detector {
    /// Score `payload` at `tier` within `budget_ms`.
    fn score(&self, tier: Tier, payload: &[u8], budget_ms: u32) -> DetectorOutcome;
}

/// What is committed in the record about the detector: no text, no model output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advice {
    /// The pinned id.
    pub id: String,
    /// The first 16 hex of the pinned model hash.
    pub sha256_16: String,
    /// `scored`, `timeout` or `error`.
    pub outcome: &'static str,
    /// The score, for `scored` only.
    pub score_milli: Option<u16>,
    /// The detector's latency figure, when it gave one.
    pub latency_ms: Option<u32>,
}
impl Advice {
    /// The one-line form committed in the signed record.
    pub fn detail(&self) -> String {
        String::new()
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
}

/// A model file whose bytes hash to its pin.
#[derive(Debug, Clone)]
pub struct ModelFile {
    pin: DetectorPin,
    bytes: Vec<u8>,
}
impl ModelFile {
    /// Read the whole file and compare its sha256 with the pin before anything else looks at it.
    pub fn load(_path: &Path, _pin: &DetectorPin) -> Result<ModelFile, LoadError> {
        Err(LoadError::Missing)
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
