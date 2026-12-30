//! Version 2 of the event: a record about its owner. The names, the mark for made-up data and the own words of the key holder stand
//! in the ledger itself, as signed records of their own (`owner.names`, `owner.word`), and [`OwnerRules`] checks over a whole ledger that
//! each record agrees with them. This file reads only: nothing here signs or writes.
//!
//! What a name, a word or a description proves: that the holder of the key wrote it. Not that it is true.
use crate::event::{
    canonical_json, closed, decode_event, decode_work, exact, hex_str, int, invalid, sig_hex,
    token, verify_event, work_subject, work_value, Event, WorkMeta,
};
use crate::vocab::{Decision, Kind};
use crate::{LedgerError, MAX_EVENT_BYTES};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// The `type` of every version 2 event.
pub const EVENT_TYPE_V2: &str = "entropa.event";
/// The `kind` (and outer label) of the record that names the owner.
pub const OWNER_NAMES: &str = "owner.names";
/// The `kind` (and outer label) of the record that defines one own word.
pub const OWNER_WORD: &str = "owner.word";
/// Different own words in one list, over the whole ledger.
pub const MAX_OWN_WORDS: usize = 64;
/// Times one own word may be defined: the first time and three changes.
pub const MAX_WORD_DEFINITIONS: usize = 4;
/// Times the names may be set: the first time and seven changes.
pub const MAX_NAMES: usize = 8;

/// The built-in labels of version 2. Closed for ever: a reader of another age must give the same verdict.
pub const LABELS_V2: [&str; 17] = [
    "nl_query",
    "ml_score",
    "rag_answer",
    "chat",
    "summary",
    "content_draft",
    "classification",
    "extraction",
    "translation",
    "recommendation",
    "moderation",
    "document_review",
    "image_analysis",
    "code_generation",
    "code_review",
    "tool_call",
    "agent_action",
];
/// The built-in reasons of version 2, closed for ever. A reason is what the caller says, not what was checked here.
pub const REASONS_V2: [&str; 21] = [
    "none",
    "policy_deny",
    "gate_pending",
    "gate_denied",
    "human_required",
    "within_limits",
    "needs_review",
    "cited_receipts",
    "guard_passed",
    "guard_refused",
    "injection_suspected",
    "check_passed",
    "check_failed",
    "user_request",
    "cost_limit",
    "rate_limit",
    "low_confidence",
    "sensitive_data",
    "out_of_scope",
    "model_error",
    "timeout",
];
/// The built-in providers of version 2, closed for ever.
pub const PROVIDERS_V2: [&str; 17] = [
    "bedrock",
    "vertex",
    "azure",
    "local",
    "sparkml",
    "fake",
    "openai",
    "anthropic",
    "google",
    "cohere",
    "mistral",
    "ollama",
    "groq",
    "xai",
    "deepseek",
    "huggingface",
    "openrouter",
];
/// The built-in actors of version 2 (who wrote a work record), closed for ever.
pub const ACTORS_V2: [&str; 8] = [
    "human-principal",
    "orchestrator-agent",
    "builder-agent",
    "operator-agent",
    "critic-agent",
    "contestor-agent",
    "observer-agent",
    "scheduler-agent",
];
/// Names nobody may take, because a page would show them like a word of its own. Closed for ever.
pub const REFUSED_NAMES: [&str; 13] = [
    "null",
    "none",
    "true",
    "false",
    "undefined",
    "unset",
    "unknown",
    "not-set",
    "not-recorded",
    "version-1",
    "synthetic",
    "verified",
    "checked",
];

/// Which ledger a version 2 ledger is; signed in every `owner.names`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerKind {
    /// AI decisions.
    Decisions,
    /// Work events.
    Work,
}
impl LedgerKind {
    /// The wire string.
    pub fn as_str(self) -> &'static str {
        match self {
            LedgerKind::Decisions => "decisions",
            LedgerKind::Work => "work",
        }
    }
    /// The kind of a ledger that holds the version 1 kinds `accept` takes; `None` for one that holds neither decisions nor work.
    pub fn of(accept: fn(Kind) -> bool) -> Option<LedgerKind> {
        if accept(Kind::PlatinumDecision) {
            Some(LedgerKind::Decisions)
        } else if accept(Kind::WorkEvent) {
            Some(LedgerKind::Work)
        } else {
            None
        }
    }
    fn parse(s: &str) -> Option<LedgerKind> {
        [LedgerKind::Decisions, LedgerKind::Work]
            .into_iter()
            .find(|k| k.as_str() == s)
    }
}

/// The lists an own word can stand in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WordList {
    /// What a decision is about.
    Label,
    /// Why, in the caller's word.
    Reason,
    /// Who served the model.
    Provider,
    /// Who wrote a work record.
    Actor,
}
impl WordList {
    /// The wire string.
    pub fn as_str(self) -> &'static str {
        match self {
            WordList::Label => "label",
            WordList::Reason => "reason",
            WordList::Provider => "provider",
            WordList::Actor => "actor",
        }
    }
    /// The list of that wire string.
    pub fn parse(s: &str) -> Option<WordList> {
        use WordList::*;
        [Label, Reason, Provider, Actor]
            .into_iter()
            .find(|k| k.as_str() == s)
    }
    /// The built-in words of the list.
    pub fn built_in(self) -> &'static [&'static str] {
        match self {
            WordList::Label => &LABELS_V2,
            WordList::Reason => &REASONS_V2,
            WordList::Provider => &PROVIDERS_V2,
            WordList::Actor => &ACTORS_V2,
        }
    }
    /// Whether a ledger of this kind holds words of the list.
    fn is_of(self, ledger: LedgerKind) -> bool {
        (self == WordList::Actor) == (ledger == LedgerKind::Work)
    }
}

/// `a-z`, `0-9` and single dashes, none first or last, 1 to 32 bytes.
fn dashed(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}
/// Whether `s` can be a tenant or a handle.
pub fn is_owner_name(s: &str) -> bool {
    dashed(s) && !s.starts_with("x-") && !REFUSED_NAMES.contains(&s)
}
/// Whether `s` has the form of an own word: `x-` and then 1 to 32 bytes in the form of a name.
pub fn is_own_word(s: &str) -> bool {
    s.strip_prefix("x-").is_some_and(dashed)
}
/// Whether `s` can be a description: 1 to 200 printable ASCII bytes, no space first or last or beside another, no `@`, and no more
/// than five digits in a row (no mail address, telephone or account number).
pub fn is_description(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=200).contains(&b.len())
        && b.iter().all(|c| (0x20..=0x7e).contains(c) && *c != b'@')
        && b[0] != b' '
        && b[b.len() - 1] != b' '
        && !s.contains("  ")
        && !b.windows(6).any(|w| w.iter().all(u8::is_ascii_digit))
}

/// The names in force, as an `owner.names` record sets them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerNames {
    /// The ledger this record is for.
    pub ledger: LedgerKind,
    /// The owner's name; `None` when the owner set none.
    pub tenant: Option<String>,
    /// The name of the node or agent; `None` when the owner set none.
    pub handle: Option<String>,
    /// The owner marks the records of this ledger as made-up data. `false` is the key holder's word, no proof of real data.
    pub synthetic: bool,
    /// The owner's description of `tenant`.
    pub tenant_text: Option<String>,
    /// The owner's description of `handle`.
    pub handle_text: Option<String>,
}

impl OwnerNames {
    /// What a record made under these names repeats of them.
    pub fn whose(&self) -> Whose {
        Whose {
            tenant: self.tenant.clone(),
            handle: self.handle.clone(),
            synthetic: self.synthetic,
        }
    }
}

/// One definition of an own word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerWord {
    /// The list it stands in.
    pub list: WordList,
    /// The word, with its `x-`.
    pub word: String,
    /// The owner's description, if there is one.
    pub text: Option<String>,
}

/// What a decision or work record repeats of the names in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Whose {
    /// See [`OwnerNames::tenant`].
    pub tenant: Option<String>,
    /// See [`OwnerNames::handle`].
    pub handle: Option<String>,
    /// See [`OwnerNames::synthetic`].
    pub synthetic: bool,
}

/// The model of a decision: ids and counts only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelV2 {
    /// Provider: a built-in or an own word.
    pub provider: String,
    /// Model id token.
    pub model_id: String,
    /// Input tokens.
    pub input_tokens: u64,
    /// Output tokens.
    pub output_tokens: u64,
    /// Cost in millionths of a dollar.
    pub cost_micro_usd: u64,
}

/// An AI decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionV2 {
    /// Whose record it is.
    pub whose: Whose,
    /// Hash of the input, the output and the run id.
    pub subject_hash: String,
    /// A built-in or an own word.
    pub label: String,
    /// The outcome.
    pub decision: Decision,
    /// A built-in or an own word: what the caller says.
    pub reason: String,
    /// The model.
    pub agent: ModelV2,
}

/// A work event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkV2 {
    /// Whose record it is.
    pub whose: Whose,
    /// Who wrote it: a built-in or an own word.
    pub actor: String,
    /// The work block, as in version 1. It fixes the subject hash.
    pub work: WorkMeta,
}

/// What a version 2 event holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyV2 {
    /// An AI decision.
    Decision(DecisionV2),
    /// A work event.
    Work(WorkV2),
    /// The names, from here on.
    Names(OwnerNames),
    /// An own word, from here on.
    Word(OwnerWord),
}

/// A signed version 2 event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventV2 {
    /// The signer's key id (16 lowercase hex).
    pub key_id: String,
    /// Unix seconds.
    pub ts: u64,
    /// What it holds.
    pub body: BodyV2,
    /// ML-DSA signature, lowercase hex.
    pub sig: String,
}

impl EventV2 {
    /// The `kind`, which is also the outer label of the record.
    pub fn kind(&self) -> &'static str {
        match &self.body {
            BodyV2::Decision(_) => Kind::PlatinumDecision.as_str(),
            BodyV2::Work(_) => Kind::WorkEvent.as_str(),
            BodyV2::Names(_) => OWNER_NAMES,
            BodyV2::Word(_) => OWNER_WORD,
        }
    }
    /// The signed fields as canonical JSON: keys sorted, no whitespace.
    pub fn canonical(&self) -> String {
        canonical_json(&Value::Object(self.fields()))
    }
    fn fields(&self) -> Map<String, Value> {
        let mut m = Map::new();
        let mut put = |k: &str, v: Value| {
            m.insert(k.to_string(), v);
        };
        put("v", json!(2));
        put("type", json!(EVENT_TYPE_V2));
        put("kind", json!(self.kind()));
        put("key_id", json!(self.key_id));
        put("ts", json!(self.ts));
        let whose = match &self.body {
            BodyV2::Decision(d) => Some(&d.whose),
            BodyV2::Work(w) => Some(&w.whose),
            _ => None,
        };
        if let Some(w) = whose {
            put("tenant", json!(w.tenant));
            put("handle", json!(w.handle));
            put("synthetic", json!(w.synthetic));
        }
        match &self.body {
            BodyV2::Decision(d) => {
                put("subject_hash", json!(d.subject_hash));
                put("label", json!(d.label));
                put("decision", json!(d.decision.as_str()));
                put("reason", json!(d.reason));
                let a = &d.agent;
                put(
                    "agent",
                    json!({"provider": a.provider, "model_id": a.model_id, "input_tokens": a.input_tokens,
                        "output_tokens": a.output_tokens, "cost_micro_usd": a.cost_micro_usd}),
                );
            }
            BodyV2::Work(w) => {
                put("subject_hash", json!(work_subject(&w.work)));
                put("label", json!(WORK_LABEL));
                put("decision", json!(Decision::Info.as_str()));
                put("reason", json!(WORK_REASON));
                put("agent", Value::Null);
                put("actor", json!(w.actor));
                put("work", work_value(&w.work));
            }
            BodyV2::Names(n) => {
                put("ledger", json!(n.ledger.as_str()));
                put("tenant", json!(n.tenant));
                put("handle", json!(n.handle));
                put("synthetic", json!(n.synthetic));
                put("tenant_text", json!(n.tenant_text));
                put("handle_text", json!(n.handle_text));
            }
            BodyV2::Word(w) => {
                put("list", json!(w.list.as_str()));
                put("word", json!(w.word));
                put("text", json!(w.text));
            }
        }
        m
    }
    /// The digest that is signed.
    pub fn digest(&self) -> [u8; 32] {
        event_digest_v2(self.canonical().as_bytes())
    }
    /// The one text of this event: its fields and signature as canonical JSON.
    pub fn text(&self) -> String {
        let mut m = self.fields();
        m.insert("sig".into(), json!(self.sig));
        canonical_json(&Value::Object(m))
    }
}

/// The label and the reason of every work record.
const WORK_LABEL: &str = "code_change";
const WORK_REASON: &str = "none";

/// The signed digest: `BLAKE3("entropa-event-v2" 0x00 || u32be(len) || canonical)`.
pub fn event_digest_v2(canonical: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"entropa-event-v2\0");
    h.update(&(canonical.len() as u32).to_be_bytes());
    h.update(canonical);
    *h.finalize().as_bytes()
}

fn opt(
    v: &Value,
    field: &str,
    fits: fn(&str) -> bool,
    rule: &str,
) -> Result<Option<String>, LedgerError> {
    match v {
        Value::Null => Ok(None),
        Value::String(s) if fits(s) => Ok(Some(s.clone())),
        _ => Err(invalid(field, rule)),
    }
}
fn name(v: &Value, field: &str) -> Result<Option<String>, LedgerError> {
    opt(v, field, is_owner_name, "must be null or an owner's name")
}
fn description(v: &Value, field: &str) -> Result<Option<String>, LedgerError> {
    opt(v, field, is_description, "must be null or a description")
}
fn flag(v: &Value, field: &str) -> Result<bool, LedgerError> {
    v.as_bool()
        .ok_or_else(|| invalid(field, "must be true or false"))
}
fn word(v: &Value, field: &str, list: WordList) -> Result<String, LedgerError> {
    match v.as_str() {
        Some(s) if list.built_in().contains(&s) || is_own_word(s) => Ok(s.to_string()),
        _ => Err(invalid(
            field,
            "neither a built-in word nor an owner's word",
        )),
    }
}
fn whose(m: &Map<String, Value>) -> Result<Whose, LedgerError> {
    Ok(Whose {
        tenant: name(&m["tenant"], "tenant")?,
        handle: name(&m["handle"], "handle")?,
        synthetic: flag(&m["synthetic"], "synthetic")?,
    })
}

const COMMON: [&str; 6] = ["v", "type", "kind", "key_id", "ts", "sig"];
const RECORD: [&str; 8] = [
    "tenant",
    "handle",
    "synthetic",
    "subject_hash",
    "label",
    "decision",
    "reason",
    "agent",
];

/// Strictly decode a version 2 event: exactly its fields, each in its form, and the one text it has.
pub fn decode_event_v2(payload: &str) -> Result<EventV2, LedgerError> {
    if payload.len() > MAX_EVENT_BYTES {
        return Err(LedgerError::Limit("event is too large".into()));
    }
    let v: Value = entropa_witness::strict_json::from_str(payload)
        .map_err(|_| invalid("payload", "not valid JSON or a duplicated key"))?;
    let kind = v
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("kind", "required"))?
        .to_string();
    let fields = |own: &[&str]| -> Result<&Map<String, Value>, LedgerError> {
        let m = exact(&v, "event", &[&COMMON, own].concat())?;
        if m["v"].as_u64() != Some(2) {
            return Err(invalid("v", "unsupported version"));
        }
        if m["type"].as_str() != Some(EVENT_TYPE_V2) {
            return Err(invalid("type", "unknown event type"));
        }
        Ok(m)
    };
    let (m, body) = if kind == Kind::PlatinumDecision.as_str() {
        let m = fields(&RECORD)?;
        let a = exact(
            &m["agent"],
            "agent",
            &[
                "provider",
                "model_id",
                "input_tokens",
                "output_tokens",
                "cost_micro_usd",
            ],
        )?;
        let body = BodyV2::Decision(DecisionV2 {
            whose: whose(m)?,
            subject_hash: hex_str(&m["subject_hash"], "subject_hash", 64)?,
            label: word(&m["label"], "label", WordList::Label)?,
            decision: closed(&m["decision"], "decision", Decision::parse)?,
            reason: word(&m["reason"], "reason", WordList::Reason)?,
            agent: ModelV2 {
                provider: word(&a["provider"], "agent.provider", WordList::Provider)?,
                model_id: token(&a["model_id"], "agent.model_id")?,
                input_tokens: int(&a["input_tokens"], "agent.input_tokens")?,
                output_tokens: int(&a["output_tokens"], "agent.output_tokens")?,
                cost_micro_usd: int(&a["cost_micro_usd"], "agent.cost_micro_usd")?,
            },
        });
        (m, body)
    } else if kind == Kind::WorkEvent.as_str() {
        let m = fields(&[&RECORD[..], &["actor", "work"]].concat())?;
        // subject hash, label, decision, reason and agent are fixed by the work block: the one text below compares them
        let body = BodyV2::Work(WorkV2 {
            whose: whose(m)?,
            actor: word(&m["actor"], "actor", WordList::Actor)?,
            work: decode_work(&m["work"])?,
        });
        (m, body)
    } else if kind == OWNER_NAMES {
        let m = fields(&[
            "ledger",
            "tenant",
            "handle",
            "synthetic",
            "tenant_text",
            "handle_text",
        ])?;
        let w = whose(m)?;
        let n = OwnerNames {
            ledger: closed(&m["ledger"], "ledger", LedgerKind::parse)?,
            tenant: w.tenant,
            handle: w.handle,
            synthetic: w.synthetic,
            tenant_text: description(&m["tenant_text"], "tenant_text")?,
            handle_text: description(&m["handle_text"], "handle_text")?,
        };
        if n.tenant.is_none() && n.tenant_text.is_some()
            || n.handle.is_none() && n.handle_text.is_some()
        {
            return Err(invalid("event", "a description without its name"));
        }
        (m, BodyV2::Names(n))
    } else if kind == OWNER_WORD {
        let m = fields(&["list", "word", "text"])?;
        let own = opt(&m["word"], "word", is_own_word, "must be an owner's word")?;
        let body = BodyV2::Word(OwnerWord {
            list: closed(&m["list"], "list", WordList::parse)?,
            word: own.ok_or_else(|| invalid("word", "required"))?,
            text: description(&m["text"], "text")?,
        });
        (m, body)
    } else {
        return Err(invalid("kind", "not in the closed list"));
    };
    let ev = EventV2 {
        key_id: hex_str(&m["key_id"], "key_id", 16)?,
        ts: int(&m["ts"], "ts")?,
        body,
        sig: sig_hex(&m["sig"])?,
    };
    if ev.text() != payload {
        return Err(invalid("payload", "not in canonical form"));
    }
    Ok(ev)
}

/// An event of either version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnyEvent {
    /// Version 1: about its owner it says nothing (`synthetic`, `tenant` and `handle` are fixed text there).
    V1(Box<Event>),
    /// Version 2.
    V2(Box<EventV2>),
}
impl AnyEvent {
    /// The `kind`, which is also the outer label of the record.
    pub fn kind(&self) -> &'static str {
        match self {
            AnyEvent::V1(e) => e.fields.kind.as_str(),
            AnyEvent::V2(e) => e.kind(),
        }
    }
    /// Who wrote a work record, and its work block; `None` for every other record.
    pub fn work(&self) -> Option<(&str, &WorkMeta)> {
        match self {
            AnyEvent::V1(e) => Some((e.fields.handle.as_str(), e.fields.work.as_ref()?)),
            AnyEvent::V2(e) => match &e.body {
                BodyV2::Work(w) => Some((&w.actor, &w.work)),
                _ => None,
            },
        }
    }
    /// Whether a ledger that holds the version 1 kinds `accept` takes may hold this event. An owner record belongs to the ledger
    /// it names, or that has its list.
    pub fn fits(&self, accept: fn(Kind) -> bool) -> bool {
        let of = |k: LedgerKind| LedgerKind::of(accept) == Some(k);
        match self {
            AnyEvent::V1(e) => accept(e.fields.kind),
            AnyEvent::V2(e) => match &e.body {
                BodyV2::Decision(_) => of(LedgerKind::Decisions),
                BodyV2::Work(_) => of(LedgerKind::Work),
                BodyV2::Names(n) => of(n.ledger),
                BodyV2::Word(w) => LedgerKind::of(accept).is_some_and(|k| w.list.is_of(k)),
            },
        }
    }
    /// The signer's key id.
    pub fn key_id(&self) -> &str {
        match self {
            AnyEvent::V1(e) => &e.fields.key_id,
            AnyEvent::V2(e) => &e.key_id,
        }
    }
    /// Unix seconds.
    pub fn ts(&self) -> u64 {
        match self {
            AnyEvent::V1(e) => e.fields.ts,
            AnyEvent::V2(e) => e.ts,
        }
    }
}

/// Decode an event of either version. The version is read from `v`; anything but 2 is given to the version 1 decoder.
pub fn decode_any(payload: &str) -> Result<AnyEvent, LedgerError> {
    // version 1 decodes itself; what it refuses is tried as version 2 only when it says so of itself
    let first = decode_event(payload);
    match first {
        Ok(e) => Ok(AnyEvent::V1(Box::new(e))),
        Err(e) if !says_version_2(payload) => Err(e),
        Err(_) => decode_event_v2(payload).map(|e| AnyEvent::V2(Box::new(e))),
    }
}
fn says_version_2(payload: &str) -> bool {
    payload.len() <= MAX_EVENT_BYTES
        && entropa_witness::strict_json::from_str(payload)
            .is_ok_and(|v: Value| v.get("v").and_then(Value::as_u64) == Some(2))
}

/// Whether the payload of a stored record says of itself that it is a ledger event of version 2 (it may still be refused as one).
/// Its type is looked at too: an approval event has a version 2 of its own, and its ledger is not one of these.
pub fn is_version_2(record: &[u8]) -> bool {
    entropa_core::transparency_log::decode_record(record).is_ok_and(|(payload, _)| {
        entropa_witness::strict_json::from_str(&payload).is_ok_and(|v: Value| {
            v.get("v").and_then(Value::as_u64) == Some(2)
                && v.get("type").and_then(Value::as_str) == Some(EVENT_TYPE_V2)
        })
    })
}

/// Why a version 2 event is refused that is signed with one key and names another.
pub const OTHER_KEY_ID: &str = "its key id is not that of the key that signed it";

/// Decode an event of either version and verify its signature under `pubkey_hex`. A version 2 event must also name that key: a page
/// shows its key id as the one that speaks. (What a version 1 event names was never compared, and that verdict stays.)
pub fn verify_any(payload: &str, pubkey_hex: &str) -> Result<AnyEvent, LedgerError> {
    let e = match verify_event(payload, pubkey_hex) {
        Ok(e) => return Ok(AnyEvent::V1(Box::new(e))),
        Err(e) if !says_version_2(payload) => return Err(e),
        Err(_) => decode_event_v2(payload)?,
    };
    if !entropa_core::verify_hex(pubkey_hex, &e.digest(), &e.sig) {
        return Err(LedgerError::Verify(
            "event signature does not verify".into(),
        ));
    }
    if e.key_id != entropa_approvals::key_id(pubkey_hex) {
        return Err(LedgerError::Verify(OTHER_KEY_ID.into()));
    }
    Ok(AnyEvent::V2(Box::new(e)))
}

/// A name or own word a record holds, and what its owner says of it: text of the key holder, never checked by anybody.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnText {
    /// The name or the word.
    pub word: String,
    /// The description in force at the record, if there is one.
    pub text: Option<String>,
    /// Whether a later record gives it another description.
    pub changed_later: bool,
}

/// A definition and the place in the ledger from which it holds.
type Placed<T> = (usize, T);

/// The definition in force at place `at`, and all later ones.
fn in_force<T>(all: &[Placed<T>], at: usize) -> Option<(&T, &[Placed<T>])> {
    let (upto, later) = all.split_at(all.partition_point(|(from, _)| *from <= at));
    Some((&upto.last()?.1, later))
}

/// The rules over a whole ledger, given its events one after the other from the first. The first refusal is the verdict.
#[derive(Debug, Clone)]
pub struct OwnerRules {
    ledger: Option<LedgerKind>,
    seen: usize,
    names: Vec<Placed<OwnerNames>>,
    words: BTreeMap<(WordList, String), Vec<Placed<Option<String>>>>,
}

impl OwnerRules {
    /// For a ledger that is read as `ledger`; `None` for one that holds neither decisions nor work, and so no version 2 event.
    pub fn new(ledger: Option<LedgerKind>) -> OwnerRules {
        OwnerRules {
            ledger,
            seen: 0,
            names: Vec::new(),
            words: BTreeMap::new(),
        }
    }
    /// Takes the next event of the ledger, or says which rule it breaks.
    pub fn next(&mut self, ev: &AnyEvent) -> Result<(), &'static str> {
        let at = self.seen;
        self.seen += 1;
        let ev = match ev {
            AnyEvent::V1(_) if self.names.is_empty() => return Ok(()),
            AnyEvent::V1(_) => return Err("a version 1 record after a version 2 record"),
            AnyEvent::V2(ev) => ev,
        };
        let Some(ledger) = self.ledger else {
            return Err("a version 2 record in a ledger that holds none");
        };
        if let BodyV2::Names(n) = &ev.body {
            if n.ledger != ledger {
                return Err("its owner's names are for another ledger");
            }
            if self.names.len() >= MAX_NAMES {
                return Err("the names are set too often");
            }
            self.names.push((at, n.clone()));
            return Ok(());
        }
        let Some((_, names)) = self.names.last() else {
            return Err("a version 2 record before the owner's names");
        };
        let whose = match &ev.body {
            BodyV2::Decision(d) if ledger == LedgerKind::Decisions => {
                self.known(WordList::Label, &d.label)?;
                self.known(WordList::Reason, &d.reason)?;
                self.known(WordList::Provider, &d.agent.provider)?;
                &d.whose
            }
            BodyV2::Work(w) if ledger == LedgerKind::Work => {
                self.known(WordList::Actor, &w.actor)?;
                &w.whose
            }
            BodyV2::Word(w) => return self.define(at, ledger, w),
            _ => return Err("not a record of this ledger"),
        };
        if (&whose.tenant, &whose.handle, whose.synthetic)
            != (&names.tenant, &names.handle, names.synthetic)
        {
            return Err("its names are not those in force");
        }
        Ok(())
    }
    fn known(&self, list: WordList, word: &str) -> Result<(), &'static str> {
        if list.built_in().contains(&word) || self.words.contains_key(&(list, word.to_string())) {
            Ok(())
        } else {
            Err("an owner's word that no record before it defines")
        }
    }
    fn define(&mut self, at: usize, ledger: LedgerKind, w: &OwnerWord) -> Result<(), &'static str> {
        if !w.list.is_of(ledger) {
            return Err("an owner's word for a list this ledger does not have");
        }
        let key = (w.list, w.word.clone());
        if !self.words.contains_key(&key) && self.own_words(w.list) >= MAX_OWN_WORDS {
            return Err("too many owner's words in one list");
        }
        let all = self.words.entry(key).or_default();
        if all.len() >= MAX_WORD_DEFINITIONS {
            return Err("an owner's word is defined too often");
        }
        all.push((at, w.text.clone()));
        Ok(())
    }
    /// The names in force at place `at` (counted from 0), and whether a later record changes anything in them. `None` in version 1.
    pub fn names_at(&self, at: usize) -> Option<(&OwnerNames, bool)> {
        let (n, later) = in_force(&self.names, at)?;
        Some((n, later.iter().any(|(_, l)| l != n)))
    }
    /// What a later record gives another value than it has at place `at`: the tenant, the handle, the mark.
    pub fn names_changed_after(&self, at: usize) -> [bool; 3] {
        in_force(&self.names, at).map_or([false; 3], |(n, later)| {
            [
                later.iter().any(|(_, l)| l.tenant != n.tenant),
                later.iter().any(|(_, l)| l.handle != n.handle),
                later.iter().any(|(_, l)| l.synthetic != n.synthetic),
            ]
        })
    }
    /// The description in force at place `at` of a word (`Some(None)`: defined without one), and whether a later record gives it another.
    /// `None` for a word not defined up to there.
    pub fn word_at(&self, at: usize, list: WordList, word: &str) -> Option<(Option<&str>, bool)> {
        let (text, later) = in_force(self.words.get(&(list, word.to_string()))?, at)?;
        Some((text.as_deref(), later.iter().any(|(_, l)| l != text)))
    }
    /// The names and own words of the event at place `at`, each with what was in force there, for a page or an export.
    pub fn own_texts(&self, at: usize, ev: &EventV2) -> Vec<OwnText> {
        let mut out = Vec::new();
        let used: Vec<(WordList, &str)> = match &ev.body {
            BodyV2::Decision(d) => vec![
                (WordList::Label, &d.label),
                (WordList::Reason, &d.reason),
                (WordList::Provider, &d.agent.provider),
            ],
            BodyV2::Work(w) => vec![(WordList::Actor, &w.actor)],
            BodyV2::Word(w) => vec![(w.list, &w.word)],
            BodyV2::Names(_) => Vec::new(),
        };
        if let (false, Some((n, later))) = (
            matches!(ev.body, BodyV2::Word(_)),
            in_force(&self.names, at),
        ) {
            let mut name = |word: &Option<String>, text: fn(&OwnerNames) -> &Option<String>| {
                out.extend(word.iter().map(|w| OwnText {
                    word: w.clone(),
                    text: text(n).clone(),
                    changed_later: later.iter().any(|(_, l)| text(l) != text(n)),
                }));
            };
            name(&n.tenant, |n| &n.tenant_text);
            name(&n.handle, |n| &n.handle_text);
        }
        for (list, w) in used {
            if let Some((text, changed_later)) = self.word_at(at, list, w) {
                out.push(OwnText {
                    word: w.to_string(),
                    text: text.map(String::from),
                    changed_later,
                });
            }
        }
        out
    }
    /// How many own words the list holds.
    pub fn own_words(&self, list: WordList) -> usize {
        self.words.keys().filter(|(l, _)| *l == list).count()
    }
    /// How many times this word was defined.
    pub fn definitions(&self, list: WordList, word: &str) -> usize {
        self.words
            .get(&(list, word.to_string()))
            .map_or(0, Vec::len)
    }
    /// How many times the names were set.
    pub fn names_set(&self) -> usize {
        self.names.len()
    }
    /// The number of events taken so far.
    pub fn seen(&self) -> usize {
        self.seen
    }
}
