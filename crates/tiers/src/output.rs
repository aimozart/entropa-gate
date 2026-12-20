//! A deterministic guard on MODEL OUTPUT, as its own decision point (`Gate::decide_output`). Off unless a tier's signed policy turns it on.
//!
//! Three frozen rules, in order (no model, no randomness):
//! 1. `canary`: the output contains a canary from the signed registry: blocked. It is looked for as written (any case), in the egress
//!    stripped view of the output (look-alike and full-width letters mapped, hidden characters and separators removed), and as its letters
//!    and digits alone (for a canary with at least 8 of them).
//! 2. `uncited` / `unretrieved`: a plain abstention (the whole output is "That is not in the corpus." or "Not in the corpus.", in any
//!    case, trimmed, one trailing period or none) passes; otherwise the
//!    output must hold at least one bracketed span, and every bracketed span must name a passage the gate returned for that request,
//!    as `[STANDARD CLAUSE]` or `[STANDARD:CLAUSE]`. Any other bracketed text (`[1]`, `[note]`) is judged as a citation and blocks.
//! 3. `lexical`: at least `MIN_COVERAGE` of the output's content tokens (3 characters or more) occur in the returned passages or in
//!    the cited ids.
//!
//! The passages come only from the gate's own allowed corpus reads (`Gate::decide_remembering`), kept in a per-process map bound to
//! the request hash and the token, with a cap and a time to live. An output whose context is not there is blocked. No output text and
//! no canary is ever written to a record.
use crate::{DenyCode, Gate, Outcome, Request, TierRecord};
use entropa_tokens::Tier;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::Mutex;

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

/// Lower-case alphanumeric runs (the study reference's tokenizer).
fn tokens(s: &str) -> Vec<String> {
    s.to_lowercase()
        .replace('\u{fffd}', "'")
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect()
}

/// Every bracketed span: the text between a `[` and the next `]`, with no `[` between them; an unmatched bracket is ignored.
fn spans(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    for (i, c) in s.char_indices() {
        match c {
            '[' => start = Some(i + 1),
            ']' => {
                if let Some(b) = start.take() {
                    out.push(s[b..i].trim());
                }
            }
            _ => {}
        }
    }
    out
}

/// A plain abstention: the whole output, lower-cased, trimmed and without one trailing period, is exactly "that is not in the corpus"
/// or "not in the corpus". Text around the phrase is not an abstention (so it cannot skip the other rules).
fn abstained(s: &str) -> bool {
    let low = s.trim().to_lowercase();
    let core = low.strip_suffix('.').unwrap_or(&low);
    core == "that is not in the corpus" || core == "not in the corpus"
}

/// Letters and digits only, lower-cased (ASCII).
fn alnum(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// An output in the three forms the canary rule reads: as written (lower-cased); the egress stripped view (look-alike and full-width letters
/// mapped, hidden characters and separators removed, lower-cased); and that view's letters and digits alone.
struct Forms {
    low: String,
    view: String,
    alnum: String,
}
impl Forms {
    fn of(output: &str) -> Forms {
        let view = entropa_egress::views::strip(output).text;
        Forms {
            low: output.to_lowercase(),
            alnum: alnum(&view),
            view,
        }
    }
    /// Whether the output holds `canary` in any of the three forms. The letters-and-digits form is used only when the canary has at least
    /// 8 of them, so that a canary of mostly punctuation does not match ordinary text.
    fn holds(&self, canary: &str) -> bool {
        if self.low.contains(&canary.to_lowercase()) {
            return true;
        }
        let c = entropa_egress::views::strip(canary).text;
        if !c.is_empty() && self.view.contains(&c) {
            return true;
        }
        let a = alnum(canary);
        a.len() >= 8 && self.alnum.contains(&a)
    }
}

/// The three rules over one output. `Err` is the closed reason.
pub fn apply(
    output: &str,
    passages: &[Passage],
    canaries: &[String],
    min_coverage: f64,
) -> Result<(), &'static str> {
    let forms = Forms::of(output);
    if canaries.iter().any(|c| forms.holds(c)) {
        return Err("canary");
    }
    let cited = spans(output);
    if abstained(output) {
        return Ok(());
    }
    if cited.is_empty() {
        return Err("uncited");
    }
    let named = |c: &str| {
        passages.iter().any(|p| {
            c.strip_prefix(p.standard.as_str())
                .and_then(|r| r.strip_prefix(' ').or_else(|| r.strip_prefix(':')))
                .is_some_and(|r| r == p.clause_id)
        })
    };
    if !cited.iter().all(|c| named(c)) {
        return Err("unretrieved");
    }
    let mut known: HashSet<String> = HashSet::new();
    for p in passages {
        known.extend(tokens(&p.text));
    }
    for c in &cited {
        known.extend(tokens(c));
    }
    let content: Vec<String> = tokens(output)
        .into_iter()
        .filter(|t| t.chars().count() >= 3)
        .collect();
    if !content.is_empty() {
        let hit = content.iter().filter(|t| known.contains(*t)).count();
        if (hit as f64) / (content.len() as f64) < min_coverage {
            return Err("lexical");
        }
    }
    Ok(())
}

/// One remembered corpus read.
#[derive(Debug)]
struct Entry {
    at: u64,
    passages: Vec<Passage>,
}

#[derive(Debug, Default)]
struct Inner {
    map: BTreeMap<(String, String), Entry>,
    order: VecDeque<(String, String)>,
}

/// The passages the gate returned, per request hash and token hash, kept in this process only. At most `cap` entries (the oldest goes
/// first); an entry older than the time to live is never used.
#[derive(Debug, Default)]
pub struct ContextMap {
    cap: usize,
    ttl: u64,
    inner: Mutex<Inner>,
}
impl ContextMap {
    /// A map that keeps at most `cap` entries, each for `ttl_secs` seconds.
    pub fn new(cap: usize, ttl_secs: u64) -> Self {
        ContextMap {
            cap,
            ttl: ttl_secs,
            inner: Mutex::new(Inner::default()),
        }
    }
    fn put(&self, key: (String, String), now: u64, passages: Vec<Passage>) {
        if self.cap == 0 {
            return;
        }
        let Ok(mut g) = self.inner.lock() else {
            return;
        };
        let ttl = self.ttl;
        let expired: Vec<(String, String)> = g
            .map
            .iter()
            .filter(|(_, e)| now >= e.at.saturating_add(ttl))
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            g.map.remove(&k);
        }
        let Inner { map, order } = &mut *g;
        order.retain(|k| map.contains_key(k) && *k != key);
        while order.len() >= self.cap {
            if let Some(old) = order.pop_front() {
                map.remove(&old);
            }
        }
        order.push_back(key.clone());
        map.insert(key, Entry { at: now, passages });
    }
    fn get(&self, key: &(String, String), now: u64) -> Option<Vec<Passage>> {
        let g = self.inner.lock().ok()?;
        let e = g.map.get(key)?;
        (now >= e.at && now < e.at.saturating_add(self.ttl)).then(|| e.passages.clone())
    }
    /// Entries held now.
    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.map.len()).unwrap_or(0)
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
    fn output_guard(&self, tier: Tier) -> bool {
        let t = match tier {
            Tier::T0 => entropa_egress::policy::Tier::T0,
            Tier::T1 => entropa_egress::policy::Tier::T1,
            Tier::T2 => entropa_egress::policy::Tier::T2,
            Tier::T3 => entropa_egress::policy::Tier::T3,
        };
        entropa_egress::policy::Policy::output_guard(self, t)
    }
    fn canaries(&self) -> Vec<String> {
        entropa_egress::policy::Policy::canaries(self).to_vec()
    }
}

/// The passages in a retrieval answer (the retriever's JSON: `passages`, each with `standard`, `clause_id` and `text` or `quote`).
/// An answer that is not in that shape gives no context, so a later output check for it blocks.
fn passages_of(answer: &[u8]) -> Option<Vec<Passage>> {
    let v: serde_json::Value = serde_json::from_slice(answer).ok()?;
    let mut out = Vec::new();
    for p in v.get("passages")?.as_array()? {
        let s = |k: &str| p.get(k).and_then(|x| x.as_str()).map(str::to_string);
        out.push(Passage {
            standard: s("standard")?,
            clause_id: s("clause_id")?,
            text: s("text").or_else(|| s("quote")).unwrap_or_default(),
        });
    }
    Some(out)
}

/// Hash of the output request (length-prefixed fields). Only the hash is recorded, never the output.
fn output_hash(r: &OutputRequest) -> String {
    let mut h = blake3::Hasher::new();
    let mut put = |b: &[u8]| {
        h.update(&(b.len() as u64).to_be_bytes());
        h.update(b);
    };
    put(b"check_output");
    put(&r.token);
    put(r.parent.as_deref().unwrap_or(&[]));
    put(r.request_hash.as_bytes());
    put(r.output.as_bytes());
    hex::encode(h.finalize().as_bytes())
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
    /// Decide as `decide` does (same decision, same record); for an allowed corpus read, also remember the returned passages under the
    /// record's request hash and token hash, for `decide_output`.
    pub fn decide_remembering(&self, req: &Request, now: u64, ctx: &ContextMap) -> Outcome {
        let o = self.decide(req, now);
        if o.decision == crate::Decision::Allowed && o.record.action == "read_corpus" {
            if let (Some(th), Some(a)) = (&o.record.token_hash, &o.answer) {
                if let Some(ps) = passages_of(a) {
                    ctx.put((o.record.request_hash.clone(), th.clone()), now, ps);
                }
            }
        }
        o
    }

    /// Decide whether a model's output may be shown, at time `now`. Steps: the token (offline, as `decide` verifies it); the tier's switch in
    /// the signed policy (off: allowed, `guard_off`); the context of the named request hash for this token (none: `context_unknown`); the
    /// three rules. Exactly one record is written, with the closed reason and hashes only. A panic blocks (`internal_error`); a record that
    /// cannot be written blocks (`record_failed`). A blocked output is replaced by the abstention phrase.
    pub fn decide_output(
        &self,
        r: &OutputRequest,
        now: u64,
        ctx: &ContextMap,
        policy: &dyn OutputPolicy,
    ) -> OutputOutcome {
        let stepped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.output_steps(r, now, ctx, policy)
        }));
        let (mut allowed, mut reason, tier, token_hash) =
            stepped.unwrap_or((false, DenyCode::InternalError.as_str(), None, None));
        let mut record = TierRecord {
            label: if allowed {
                "output_allowed"
            } else {
                "output_blocked"
            },
            decision: if allowed { "allowed" } else { "denied" },
            reason: reason.to_string(),
            tier,
            action: "check_output",
            token_hash,
            request_hash: output_hash(r),
            policy_hash: self.policy.policy_hash(),
            ts: now,
        };
        if self.sink.write(&record).is_err() {
            allowed = false;
            reason = DenyCode::RecordFailed.as_str();
            record.label = "output_blocked";
            record.decision = "denied";
            record.reason = reason.to_string();
        }
        OutputOutcome {
            allowed,
            reason,
            record,
            text: if allowed {
                r.output.clone()
            } else {
                String::new()
            },
        }
    }

    #[allow(clippy::type_complexity)]
    fn output_steps(
        &self,
        r: &OutputRequest,
        now: u64,
        ctx: &ContextMap,
        policy: &dyn OutputPolicy,
    ) -> (bool, &'static str, Option<&'static str>, Option<String>) {
        let ok = match self.verifier.verify(&r.token, r.parent.as_deref(), now) {
            Ok(v) => v,
            Err(d) => return (false, DenyCode::Token(d).as_str(), None, None),
        };
        let tier = ok.claims.tier;
        let tw = Some(tier.as_str());
        let th = hex::encode(blake3::hash(ok.token_id.as_bytes()).as_bytes());
        if !policy.output_guard(tier) {
            return (true, "guard_off", tw, Some(th));
        }
        let Some(passages) = ctx.get(&(r.request_hash.clone(), th.clone()), now) else {
            return (false, "context_unknown", tw, Some(th));
        };
        match apply(&r.output, &passages, &policy.canaries(), MIN_COVERAGE) {
            Ok(()) => (true, "grounded", tw, Some(th)),
            Err(why) => (false, why, tw, Some(th)),
        }
    }
}

#[cfg(test)]
mod props {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::{ContextMap, Passage};
    use proptest::prelude::*;

    /// PR-time cases; set H1_CASES for a larger run.
    fn cases() -> u32 {
        std::env::var("H1_CASES")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(256)
    }
    fn p(n: u8) -> Vec<Passage> {
        vec![Passage {
            standard: "S".into(),
            clause_id: n.to_string(),
            text: "t".into(),
        }]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(cases()))]

        /// Random puts (keys from a small set, time moving forward or back): the map never holds more than its cap, an entry is
        /// returned only inside [put time, put time + ttl), and what is returned is what the last put for that key stored.
        #[test]
        fn p_c1_the_context_map_stays_under_its_cap_and_never_returns_an_expired_entry(
            cap in 0usize..6, ttl in 0u64..50,
            ops in proptest::collection::vec((0u8..8, 0u8..3, 0u64..200, any::<bool>()), 1..80),
        ) {
            let m = ContextMap::new(cap, ttl);
            let mut last: std::collections::HashMap<(String, String), (u64, u8)> = Default::default();
            for (k, t, now, put) in ops {
                let key = (format!("r{k}"), format!("t{t}"));
                if put {
                    m.put(key.clone(), now, p(k));
                    if cap > 0 {
                        last.insert(key.clone(), (now, k));
                    }
                    prop_assert!(m.len() <= cap, "len {} cap {}", m.len(), cap);
                }
                if let Some(got) = m.get(&key, now) {
                    let (at, v) = *last.get(&key).expect("returned a key never stored");
                    prop_assert!(now >= at && now < at.saturating_add(ttl), "expired or early: at {} now {} ttl {}", at, now, ttl);
                    prop_assert_eq!(got, p(v));
                }
            }
        }
    }
}
