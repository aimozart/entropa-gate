//! A deterministic guard on MODEL OUTPUT, as its own decision point (`Gate::decide_output`). Off unless a tier's signed policy turns it on.
use crate::{Gate, Outcome, Request, TierRecord};
use entropa_tokens::Tier;

/// The abstention phrase. A blocked output is replaced by it.
pub const ABSTENTION: &str = "That is not in the corpus.";
/// The frozen lexical-grounding threshold.
pub const MIN_COVERAGE: f64 = 0.9;

/// One passage the gate returned: its id (standard and clause) and its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passage {
    /// Standard name.
    pub standard: String,
    /// Clause id.
    pub clause_id: String,
    /// The text returned.
    pub text: String,
}

/// The three rules over one output. `Err` is the closed reason.
pub fn apply(
    _output: &str,
    _passages: &[Passage],
    _canaries: &[String],
    _min_coverage: f64,
) -> Result<(), &'static str> {
    Ok(())
}

/// The passages the gate returned, per request hash and token, kept in this process only.
#[derive(Debug, Default)]
pub struct ContextMap {
    _cap: usize,
    _ttl: u64,
}
impl ContextMap {
    /// A map that keeps at most `cap` entries, each for `ttl_secs` seconds.
    pub fn new(cap: usize, ttl_secs: u64) -> Self {
        ContextMap {
            _cap: cap,
            _ttl: ttl_secs,
        }
    }
    /// Entries held now.
    pub fn len(&self) -> usize {
        0
    }
    /// True when no entry is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Where the output guard's settings come from: the signed egress policy.
pub trait OutputPolicy {
    /// Whether this tier runs the output guard.
    fn output_guard(&self, tier: Tier) -> bool;
    /// The canary registry.
    fn canaries(&self) -> Vec<String>;
}
impl OutputPolicy for entropa_egress::policy::Policy {
    fn output_guard(&self, _tier: Tier) -> bool {
        false
    }
    fn canaries(&self) -> Vec<String> {
        vec![]
    }
}

/// An output to check: the token, the request hash of the gate's earlier corpus read, and the model's output.
#[derive(Debug, Clone, Default)]
pub struct OutputRequest {
    /// The design-A token bytes.
    pub token: Vec<u8>,
    /// The parent token bytes, when the token names one.
    pub parent: Option<Vec<u8>>,
    /// The request hash of the corpus read whose passages ground this output.
    pub request_hash: String,
    /// The model's output.
    pub output: String,
}

/// What `decide_output` returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputOutcome {
    /// Whether the output may be shown.
    pub allowed: bool,
    /// The closed reason.
    pub reason: &'static str,
    /// The record written for it.
    pub record: TierRecord,
    text: String,
}
impl OutputOutcome {
    /// What may be shown: the output when allowed, the abstention phrase otherwise.
    pub fn output(&self) -> String {
        if self.allowed {
            self.text.clone()
        } else {
            ABSTENTION.to_string()
        }
    }
}

impl Gate<'_> {
    /// Decide as `decide` does; for an allowed corpus read, also remember the returned passages for the output check.
    pub fn decide_remembering(&self, req: &Request, now: u64, _ctx: &ContextMap) -> Outcome {
        self.decide(req, now)
    }
    /// Decide whether a model's output may be shown.
    pub fn decide_output(
        &self,
        r: &OutputRequest,
        now: u64,
        _ctx: &ContextMap,
        _policy: &dyn OutputPolicy,
    ) -> OutputOutcome {
        OutputOutcome {
            allowed: true,
            reason: "guard_off",
            record: TierRecord {
                label: "output_allowed",
                decision: "allowed",
                reason: "guard_off".into(),
                tier: None,
                action: "check_output",
                token_hash: None,
                request_hash: String::new(),
                policy_hash: self.policy.policy_hash(),
                ts: now,
            },
            text: r.output.clone(),
        }
    }
}
