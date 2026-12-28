//! The rule language: a closed, total, hashed policy document. No scripting, no client patterns, no includes, no network fetch. An invalid or
//! unverifiable policy is fail closed (F3).
use crate::detect::{Det, DetectCfg, Term};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::str::FromStr;

/// Access tier of the caller (T0 public, T1 staff, T2 agents, T3 build).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[allow(missing_docs)]
pub enum Tier {
    T0,
    T1,
    T2,
    T3,
}
impl Tier {
    /// The wire id.
    pub fn as_str(self) -> &'static str {
        ["T0", "T1", "T2", "T3"][self as usize]
    }
}
impl FromStr for Tier {
    type Err = ();
    fn from_str(s: &str) -> Result<Tier, ()> {
        match s {
            "T0" => Ok(Tier::T0),
            "T1" => Ok(Tier::T1),
            "T2" => Ok(Tier::T2),
            "T3" => Ok(Tier::T3),
            _ => Err(()),
        }
    }
}

/// What to do with a match. Ordered by strictness: allow < redact < block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[allow(missing_docs)]
pub enum Mode {
    AllowWithRecord,
    Redact,
    Block,
}
impl Mode {
    fn parse(s: &str) -> Option<Mode> {
        match s {
            "allow_with_record" => Some(Mode::AllowWithRecord),
            "redact" => Some(Mode::Redact),
            "block" => Some(Mode::Block),
            _ => None,
        }
    }
}

/// Which engine decides a tier's requests. `Detector` (the field omitted) is the detector-based engine; `AllowThenDetector` first runs the word-list gate
/// (module `allow`) on the request text and refuses the whole request if it does not pass, then runs the detectors as usual.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Engine {
    /// The detectors only (default).
    Detector,
    /// The word-list gate, then the detectors.
    AllowThenDetector,
}
impl Engine {
    /// The wire string.
    pub fn as_str(self) -> &'static str {
        match self {
            Engine::Detector => "detector",
            Engine::AllowThenDetector => "allow_then_detector",
        }
    }
    fn parse(s: &str) -> Option<Engine> {
        match s {
            "detector" => Some(Engine::Detector),
            "allow_then_detector" => Some(Engine::AllowThenDetector),
            _ => None,
        }
    }
}

/// The kind of an embedded detector model: an encoder that scores text, or a judge model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DetectorKind {
    /// A small encoder (CPU).
    Encoder,
    /// A judge model.
    Judge,
}

/// The signed pin of one embedded detector model for a tier: the model file must hash to `sha256` or it is not loaded. Advisory only.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DetectorPin {
    /// Lowercase id (a to z, 0 to 9, dash), 1 to 64 characters.
    pub id: String,
    /// Encoder or judge.
    pub kind: DetectorKind,
    /// The sha256 of the model file, 64 lowercase hex.
    pub sha256: String,
    /// The time budget per call in milliseconds, 1 to 10000.
    pub budget_ms: u32,
}

/// Why a policy was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// Not valid JSON or not the policy shape.
    Malformed(String),
    /// The signature did not verify.
    Signature,
    /// Valid shape, invalid content.
    Invalid(String),
}

/// Verifies a policy signature over the canonical bytes. EG1 injects this; the real ML-DSA verifier is wired in a later stage (EG3), so EG1
/// proves fail-closed on a bad verdict only, not that policies are signed.
pub trait PolicyVerifier {
    /// True when `signature` is a valid signature over `canonical`.
    fn verify(&self, canonical: &[u8], signature: &str) -> bool;
}

/// A deterministic hash check for tests. It is NOT a signature scheme.
pub struct DevHashVerifier(Vec<u8>);
impl DevHashVerifier {
    /// A verifier with a key.
    pub fn new(key: &[u8]) -> DevHashVerifier {
        DevHashVerifier(key.to_vec())
    }
}
impl PolicyVerifier for DevHashVerifier {
    fn verify(&self, canonical: &[u8], signature: &str) -> bool {
        dev_sig(&self.0, canonical) == signature
    }
}
fn dev_sig(key: &[u8], canonical: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(key);
    h.update(canonical);
    hex::encode(h.finalize())
}
/// The same value with the keys of every object in sorted order. serde_json keeps the text's key order when any crate in the build turns on its
/// `preserve_order` feature, so the order is set here explicitly: the canonical bytes (signed and hashed) then depend on the content only.
fn sorted(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let mut out = serde_json::Map::new();
            for k in keys {
                out.insert(k.clone(), sorted(&m[k]));
            }
            Value::Object(out)
        }
        Value::Array(a) => Value::Array(a.iter().map(sorted).collect()),
        other => other.clone(),
    }
}
fn canonical_of(v: &Value) -> Vec<u8> {
    // remove the signature BEFORE sorting: with `preserve_order`, removing a key moves the last key into its place
    let mut v = v.clone();
    if let Some(o) = v.as_object_mut() {
        o.remove("signature");
    }
    serde_json::to_vec(&sorted(&v)).unwrap_or_default()
}
/// Add a dev signature to a policy JSON text (tests and tools).
pub fn sign_dev(json_text: &str, key: &[u8]) -> String {
    let mut v: Value = serde_json::from_str(json_text).unwrap_or(Value::Null);
    let sig = dev_sig(key, &canonical_of(&v));
    if let Some(o) = v.as_object_mut() {
        o.insert("signature".into(), Value::String(sig));
    }
    v.to_string()
}

/// The default policy template (EG0 section 3), without a signature.
pub fn template_json(host: &str) -> String {
    let lim = |bytes: u64, depth: u64, fields: u64, att: u64, attb: u64, tail: u64| json!({"bytes":bytes,"depth":depth,"fields":fields,"attachments":att,"attachment_bytes":attb,"tail_bytes":tail});
    let dets = |email: &str| json!({"D1":"block","D2":"block","D3":"block","D4":"block","D5.id":"block","D5.email":email,"D5.phone":email,"D5.dob":"block","D6":"allow_with_record","D7":"block","D8":"block"});
    json!({
        "version":"1","name":"eg1-default","key_id":"dev",
        "destinations":[{"id":"d1","scheme":"https","host":host,"port":443,"allow_tiers":["T1","T2","T3"]}],
        "limits":{"T0":lim(0,0,0,0,0,0),"T1":lim(65536,8,256,0,0,4096),"T2":lim(262144,16,1024,4,1048576,4096),"T3":lim(1048576,32,4096,8,4194304,8192)},
        "detectors":{"T0":dets("block"),"T1":dets("redact"),"T2":dets("redact"),"T3":dets("redact")},
        "tiers":{"T0":{"allow_egress":false},"T1":{"allow_egress":true},"T2":{"allow_egress":true},"T3":{"allow_egress":true}},
        "terms":[],"markers":[],"marker_key":"","examples":[]
    })
    .to_string()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDest {
    id: String,
    scheme: String,
    host: String,
    port: u16,
    allow_tiers: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLimits {
    bytes: usize,
    depth: usize,
    fields: usize,
    attachments: usize,
    attachment_bytes: usize,
    tail_bytes: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTier {
    allow_egress: bool,
    #[serde(default)]
    engine: Option<String>,
    #[serde(default)]
    detector: Option<RawPin>,
    #[serde(default)]
    output_guard: bool,
    /// Any value that is present, `null` included, is `Some`: only a 64 hex string is accepted later.
    #[serde(default, deserialize_with = "present")]
    detector_pack: Option<Value>,
}
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}
/// A detector pack pin: the sha256 of the pack's signed manifest, 64 lowercase hex.
fn pack_pin_of(v: &Value) -> Result<String, PolicyError> {
    match v.as_str() {
        Some(s)
            if s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
        {
            Ok(s.to_string())
        }
        _ => bad("detector_pack"),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPin {
    id: String,
    kind: String,
    sha256: String,
    budget_ms: u64,
}
fn pin_of(r: &RawPin) -> Result<DetectorPin, PolicyError> {
    let id_ok = !r.id.is_empty()
        && r.id.len() <= 64
        && r.id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !id_ok {
        return bad("detector id");
    }
    let kind = match r.kind.as_str() {
        "encoder" => DetectorKind::Encoder,
        "judge" => DetectorKind::Judge,
        _ => return bad("detector kind"),
    };
    if r.sha256.len() != 64
        || !r
            .sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return bad("detector sha256");
    }
    let budget_ms = match u32::try_from(r.budget_ms) {
        Ok(b) if (1..=10_000).contains(&b) => b,
        _ => return bad("detector budget_ms"),
    };
    Ok(DetectorPin {
        id: r.id.clone(),
        kind,
        sha256: r.sha256.clone(),
        budget_ms,
    })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTerm {
    words: Vec<String>,
    whole_word: bool,
    all: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    version: String,
    name: String,
    key_id: String,
    #[serde(default)]
    signature: String,
    destinations: Vec<RawDest>,
    limits: BTreeMap<String, RawLimits>,
    detectors: BTreeMap<String, BTreeMap<String, String>>,
    tiers: BTreeMap<String, RawTier>,
    terms: Vec<RawTerm>,
    markers: Vec<String>,
    marker_key: String,
    examples: Vec<String>,
    /// Registered names (optional; read as a JSON value so that every malformed list is an invalid policy, not a parse error).
    #[serde(default)]
    names: Option<Value>,
    /// The output guard's canary registry (optional; read as a JSON value so that every malformed list is an invalid policy).
    #[serde(default)]
    canaries: Option<Value>,
}

/// Most canaries a policy may register.
pub const MAX_CANARIES: usize = 1_000;

/// The canary registry: 8 to 128 printable ASCII characters each (no spaces or controls), strictly ascending in ASCII byte order, and no
/// two equal when case is ignored (the output guard matches them case-insensitively).
fn canaries_of(v: &Option<Value>) -> Result<Vec<String>, PolicyError> {
    let Some(v) = v else {
        return Ok(vec![]);
    };
    let Some(a) = v.as_array() else {
        return bad("canaries must be a list");
    };
    if a.len() > MAX_CANARIES {
        return bad("canaries: at most 1,000");
    }
    let mut out: Vec<String> = Vec::with_capacity(a.len());
    for x in a {
        let Some(c) = x.as_str() else {
            return bad("canaries: every entry must be a string");
        };
        if !(8..=128).contains(&c.len()) || !c.bytes().all(|b| b.is_ascii_graphic()) {
            return bad("canaries: an entry is not 8 to 128 printable ASCII characters");
        }
        if out.last().is_some_and(|prev| prev.as_str() >= c) {
            return bad("canaries must be in strictly ascending ASCII byte order (no duplicates)");
        }
        if out.iter().any(|prev| prev.eq_ignore_ascii_case(c)) {
            return bad("canaries: two entries differ only in case");
        }
        out.push(c.to_string());
    }
    Ok(out)
}

/// Most names a policy may register.
pub const MAX_NAMES: usize = 5_000;

/// A registered name: one to three hyphen-joined parts, each a capital ASCII letter followed by 1 to 23 lower-case ASCII letters.
fn name_ok(n: &str) -> bool {
    let parts: Vec<&str> = n.split('-').collect();
    (1..=3).contains(&parts.len())
        && parts.iter().all(|p| {
            let b = p.as_bytes();
            (2..=24).contains(&b.len())
                && b[0].is_ascii_uppercase()
                && b[1..].iter().all(u8::is_ascii_lowercase)
        })
}

/// The list of registered names: an array of valid names in strictly ascending ASCII byte order (so no duplicates, and one signed form per set).
fn names_of(v: &Option<Value>) -> Result<Vec<String>, PolicyError> {
    let Some(v) = v else {
        return Ok(vec![]);
    };
    let Some(a) = v.as_array() else {
        return bad("names must be a list");
    };
    if a.len() > MAX_NAMES {
        return bad("names: at most 5,000");
    }
    let mut out: Vec<String> = Vec::with_capacity(a.len());
    for x in a {
        let Some(n) = x.as_str() else {
            return bad("names: every entry must be a string");
        };
        if !name_ok(n) {
            return bad("names: an entry is not a valid name");
        }
        if out.last().is_some_and(|prev| prev.as_str() >= n) {
            return bad("names must be in strictly ascending ASCII byte order (no duplicates)");
        }
        out.push(n.to_string());
    }
    Ok(out)
}

/// A destination on the closed list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    /// Id used in records.
    pub id: String,
    /// `https` or `http`.
    pub scheme: String,
    /// Lower-case ASCII host.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Tiers that may use it.
    pub allow_tiers: Vec<Tier>,
}

/// Size and shape limits of a tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Body bytes.
    pub bytes: usize,
    /// JSON depth.
    pub depth: usize,
    /// JSON values.
    pub fields: usize,
    /// Attachments per request.
    pub attachments: usize,
    /// Bytes per attachment.
    pub attachment_bytes: usize,
    /// Conversation tail bytes joined to the scan.
    pub tail_bytes: usize,
}

/// A verified, valid policy.
#[derive(Debug, Clone)]
pub struct Policy {
    hash: String,
    version: String,
    dests: Vec<Destination>,
    limits: BTreeMap<Tier, Limits>,
    modes: BTreeMap<(Tier, Det), Mode>,
    egress: BTreeMap<Tier, bool>,
    engines: BTreeMap<Tier, Engine>,
    names: Vec<String>,
    pins: BTreeMap<Tier, DetectorPin>,
    packs: BTreeMap<Tier, String>,
    canaries: Vec<String>,
    output_guards: BTreeMap<Tier, bool>,
    cfg: DetectCfg,
}

fn bad<T>(m: &str) -> Result<T, PolicyError> {
    Err(PolicyError::Invalid(m.to_string()))
}
fn host_ok(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        && !h.starts_with(['.', '-'])
        && !h.ends_with(['.', '-'])
        && !h.contains("..")
        && !h
            .split('.')
            .any(|l| l.is_empty() || l.starts_with("xn--") || l.len() > 63)
        && !h.split('.').all(|l| l.bytes().all(|b| b.is_ascii_digit()))
        && h.contains('.')
}

impl Policy {
    /// Parse, verify the signature, then validate. Any failure is an error; callers must then block (F3).
    pub fn parse(json_text: &str, verifier: &dyn PolicyVerifier) -> Result<Policy, PolicyError> {
        // a repeated key would let the signed bytes and a plain reader of the file disagree: it is refused
        let v: Value = crate::strict_json::from_str(json_text).map_err(PolicyError::Malformed)?;
        let canonical = canonical_of(&v);
        let sig = v.get("signature").and_then(Value::as_str).unwrap_or("");
        if !verifier.verify(&canonical, sig) {
            return Err(PolicyError::Signature);
        }
        let raw: Raw =
            serde_json::from_value(v).map_err(|e| PolicyError::Malformed(e.to_string()))?;
        let _ = (&raw.name, &raw.key_id, &raw.signature);
        if raw.version.is_empty() {
            return bad("empty version");
        }
        let mut dests = Vec::new();
        for d in &raw.destinations {
            if !matches!(d.scheme.as_str(), "https" | "http")
                || !host_ok(&d.host)
                || d.port == 0
                || d.id.is_empty()
            {
                return bad("destination");
            }
            let mut tiers = Vec::new();
            for t in &d.allow_tiers {
                match t.parse::<Tier>() {
                    Ok(Tier::T0) | Err(()) => {
                        return bad("destination tiers (T0 can never have a destination)")
                    }
                    Ok(t) => tiers.push(t),
                }
            }
            dests.push(Destination {
                id: d.id.clone(),
                scheme: d.scheme.clone(),
                host: d.host.clone(),
                port: d.port,
                allow_tiers: tiers,
            });
        }
        let mut limits = BTreeMap::new();
        for (k, l) in &raw.limits {
            let Ok(t) = k.parse::<Tier>() else {
                return bad("limits tier");
            };
            limits.insert(
                t,
                Limits {
                    bytes: l.bytes,
                    depth: l.depth,
                    fields: l.fields,
                    attachments: l.attachments,
                    attachment_bytes: l.attachment_bytes,
                    tail_bytes: l.tail_bytes,
                },
            );
        }
        let mut egress = BTreeMap::new();
        let mut engines = BTreeMap::new();
        let mut pins = BTreeMap::new();
        let mut packs = BTreeMap::new();
        let mut output_guards = BTreeMap::new();
        for (k, t) in &raw.tiers {
            let Ok(tier) = k.parse::<Tier>() else {
                return bad("tiers");
            };
            if tier == Tier::T0 && t.allow_egress {
                return bad("T0 has no egress");
            }
            egress.insert(tier, t.allow_egress);
            if let Some(e) = &t.engine {
                let Some(e) = Engine::parse(e) else {
                    return bad("engine");
                };
                engines.insert(tier, e);
            }
            if let Some(p) = &t.detector {
                pins.insert(tier, pin_of(p)?);
            }
            if let Some(v) = &t.detector_pack {
                // a pack runs a model: the policy must pin that model too
                if t.detector.is_none() {
                    return bad("detector_pack without detector");
                }
                packs.insert(tier, pack_pin_of(v)?);
            }
            output_guards.insert(tier, t.output_guard);
        }
        let mut modes = BTreeMap::new();
        for (k, m) in &raw.detectors {
            let Ok(tier) = k.parse::<Tier>() else {
                return bad("detectors tier");
            };
            for (d, mode) in m {
                let (Some(det), Some(mode)) = (Det::parse(d), Mode::parse(mode)) else {
                    return bad("detector id or mode");
                };
                modes.insert((tier, det), mode);
            }
        }
        for t in [Tier::T0, Tier::T1, Tier::T2, Tier::T3] {
            if !limits.contains_key(&t) || !egress.contains_key(&t) {
                return bad("every tier needs limits and a tier entry");
            }
        }
        let get = |t: Tier, d: Det| modes.get(&(t, d)).copied().unwrap_or(Mode::Block);
        for d in [Det::D1, Det::D2, Det::D3, Det::D4] {
            if get(Tier::T3, d) != Mode::Block {
                return bad("D1 to D4 may not be below block at T3");
            }
        }
        for d in [Det::D1, Det::D2, Det::D3, Det::D4, Det::D5Id] {
            if get(Tier::T3, d) < get(Tier::T1, d) || get(Tier::T2, d) < get(Tier::T1, d) {
                return bad("floor classes may not loosen toward higher tiers");
            }
        }
        let names = names_of(&raw.names)?;
        let canaries = canaries_of(&raw.canaries)?;
        let cfg = DetectCfg {
            terms: raw
                .terms
                .iter()
                .map(|t| Term {
                    words: t.words.clone(),
                    whole_word: t.whole_word,
                    all: t.all,
                })
                .collect(),
            markers: raw.markers.clone(),
            marker_key: raw.marker_key.clone().into_bytes(),
            examples: raw.examples.clone(),
        };
        let mut h = Sha256::new();
        h.update(&canonical);
        Ok(Policy {
            hash: hex::encode(h.finalize()),
            version: raw.version,
            dests,
            limits,
            modes,
            egress,
            engines,
            names,
            pins,
            packs,
            canaries,
            output_guards,
            cfg,
        })
    }

    /// The policy hash (over the canonical bytes without the signature).
    pub fn hash(&self) -> String {
        self.hash.clone()
    }
    /// The policy version.
    pub fn version(&self) -> &str {
        &self.version
    }
    /// The mode of a detector at a tier (default block).
    pub fn mode(&self, tier: Tier, det: Det) -> Mode {
        self.modes.get(&(tier, det)).copied().unwrap_or(Mode::Block)
    }
    /// The limits of a tier.
    pub fn limits(&self, tier: Tier) -> Limits {
        self.limits.get(&tier).copied().unwrap_or(Limits {
            bytes: 0,
            depth: 0,
            fields: 0,
            attachments: 0,
            attachment_bytes: 0,
            tail_bytes: 0,
        })
    }
    /// May this tier send at all?
    pub fn allows_egress(&self, tier: Tier) -> bool {
        tier != Tier::T0 && self.egress.get(&tier).copied().unwrap_or(false)
    }
    /// The canary registry for the output guard (empty when the policy has none), in ascending order.
    pub fn canaries(&self) -> &[String] {
        &self.canaries
    }
    /// Whether this tier runs the output guard (off unless the signed policy turns it on).
    pub fn output_guard(&self, tier: Tier) -> bool {
        self.output_guards.get(&tier).copied().unwrap_or(false)
    }
    /// The registered names (empty when the policy has none), in ascending order.
    pub fn names(&self) -> &[String] {
        &self.names
    }
    /// The engine of a tier (default: the detectors only).
    pub fn engine(&self, tier: Tier) -> Engine {
        self.engines.get(&tier).copied().unwrap_or(Engine::Detector)
    }
    /// The pinned detector model of a tier, if the signed policy names one.
    pub fn detector_pin(&self, tier: Tier) -> Option<&DetectorPin> {
        self.pins.get(&tier)
    }
    /// The pinned detector pack of a tier (the sha256 of its signed manifest), if the signed policy names one.
    pub fn detector_pack(&self, tier: Tier) -> Option<&str> {
        self.packs.get(&tier).map(String::as_str)
    }
    /// The detector configuration.
    pub fn detect_cfg(&self) -> &DetectCfg {
        &self.cfg
    }
    /// The closed-list destination an exact URL names for this tier, or `None`.
    pub fn destination(&self, url: &str, tier: Tier) -> Option<&Destination> {
        if tier == Tier::T0 {
            return None;
        }
        let u = parse_url(url)?;
        if u.userinfo {
            return None;
        }
        self.dests.iter().find(|d| {
            d.scheme == u.scheme
                && d.host == u.host
                && d.port == u.port
                && d.allow_tiers.contains(&tier)
        })
    }
}

/// A strictly parsed URL.
pub struct ParsedUrl {
    /// Lower-case scheme.
    pub scheme: String,
    /// Lower-case host.
    pub host: String,
    /// Port (default per scheme).
    pub port: u16,
    /// Userinfo present.
    pub userinfo: bool,
}

/// Strict URL parsing for the destination check: no whitespace or control characters, no backslashes, no IP literals, no punycode, no trailing dot.
pub fn parse_url(url: &str) -> Option<ParsedUrl> {
    if url.is_empty()
        || url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
        || !url.is_ascii()
    {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "https" | "http") {
        return None;
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let auth = &rest[..end];
    let userinfo = auth.contains('@');
    if userinfo {
        return Some(ParsedUrl {
            scheme,
            host: String::new(),
            port: 0,
            userinfo: true,
        });
    }
    let (host, port) = match auth.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()?),
        None => (auth, if scheme == "https" { 443 } else { 80 }),
    };
    let host = host.to_ascii_lowercase();
    if !host_ok(&host) {
        return None;
    }
    Some(ParsedUrl {
        scheme,
        host,
        port,
        userinfo: false,
    })
}
