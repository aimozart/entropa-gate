//! EG1g: decide what MAY leave, not what looks like a secret (a stage record (not published)). Two default-deny layers:
//! - L1, a typed channel: a closed record of kinds (code, hash, id, number, boolean). Unknown or missing field, wrong type, repeated key, unparsable body: refused. A secret cannot ride in a field whose grammar cannot hold it.
//! - L2, a free-text channel: accepted only if EVERY token is in a pinned vocabulary, with plain punctuation only, no token of more than four digits and no more than eight digits in all and no token over 24 characters.
//!
//! A refusal is whole (no partial redaction) and carries one closed reason code; the refused text is never echoed. This is a gate by construction, not a detector: it does not see a secret written as ordinary
//! dictionary words (a documented open limit, a stage record (not published) section 2, L3).

use serde::de::{Deserializer, MapAccess, Visitor};
use std::collections::HashSet;
use std::sync::{Arc, OnceLock};

/// Largest body or text checked (64 KiB).
pub const MAX_BYTES: usize = 64 * 1024;
/// Longest token (letters or digits).
pub const MAX_TOKEN: usize = 24;
/// Most digits in one token.
pub const MAX_DIGITS: usize = 4;
/// Most digits in a whole free text, however they are separated (EG1h): words, punctuation and new lines do not reset it. Digits inside registered tokens do not count.
pub const MAX_TOTAL_DIGITS: usize = 8;
/// Largest whole number a typed field may hold (survives JSON everywhere).
const MAX_SAFE_INT: u64 = (1 << 53) - 1;
/// The pinned base word list (see crates/egress/vocab/NOTICE-wordlist.txt for its origin and licence).
const BASE_WORDS: &str = include_str!("../vocab/base-words.txt");
/// British spellings derived by rule from the base list (scripts/gen-british-variants.py; variant, source word, rule).
const BRITISH_VARIANTS: &str = include_str!("../vocab/british-variants.txt");
/// Everyday work words missing from the base list, each with a reason (word, reason).
const WORK_WORDS: &str = include_str!("../vocab/work-words.txt");
/// The closed contraction table (suffix, stem): 'll and 've after a listed stem, and a negative stem before 't.
const CONTRACTIONS: &str = include_str!("../vocab/contractions.txt");
/// Hyphen-joined tokens with a digit that free text may hold (EG1h D3); every other hyphen run with a digit is refused.
const BASE_HYPHEN_DIGIT: &str = include_str!("../vocab/hyphen-digit.txt");
/// Registered ALL-CAPS acronyms (EG1h D4).
const BASE_ACRONYMS: &str = include_str!("../vocab/acronyms.txt");

fn list_lines(text: &str) -> HashSet<String> {
    text.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// Why a body or a text was refused (closed list; no input text in any of them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Nothing to check (empty body or text).
    Empty,
    /// Over the size limit (64 KiB).
    TooLarge,
    /// Not text: invalid UTF-8, a NUL or another control character.
    NotText,
    /// A typed body that is not a JSON object, has trailing text, or cannot be read.
    NotJson,
    /// A typed body with a repeated key.
    DuplicateKey,
    /// A typed body with a key the schema does not name.
    UnknownField,
    /// A typed body without a key the schema names.
    MissingField,
    /// A typed value of the wrong JSON type.
    WrongType,
    /// A typed value of the right type that the field's grammar does not allow.
    BadValue,
    /// A non-ASCII character in free text.
    NonAscii,
    /// A character or run of characters outside the allowed punctuation.
    BadPunctuation,
    /// A token longer than 24 characters.
    TokenTooLong,
    /// A token of more than four digits.
    DigitRun,
    /// A token that is not in the vocabulary.
    UnknownWord,
    /// A word in a case pattern no sentence uses (mixed case inside a word).
    OddCase,
    /// More than eight digits in the whole text, however they are separated (EG1h).
    DigitBudget,
}

impl Reason {
    /// The closed code string.
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Empty => "empty",
            Reason::TooLarge => "too_large",
            Reason::NotText => "not_text",
            Reason::NotJson => "not_json",
            Reason::DuplicateKey => "duplicate_key",
            Reason::UnknownField => "unknown_field",
            Reason::MissingField => "missing_field",
            Reason::WrongType => "wrong_type",
            Reason::BadValue => "bad_value",
            Reason::NonAscii => "non_ascii",
            Reason::BadPunctuation => "bad_punctuation",
            Reason::TokenTooLong => "token_too_long",
            Reason::DigitRun => "digit_run",
            Reason::UnknownWord => "unknown_word",
            Reason::OddCase => "odd_case",
            Reason::DigitBudget => "digit_budget",
        }
    }
}

/// The kinds a typed field can have.
#[derive(Debug, Clone)]
pub enum Kind {
    /// One of a closed list of strings.
    Code(Vec<String>),
    /// Exactly 64 lower-case hex digits.
    Hash,
    /// One of the ids registered for the tenant.
    Id(Vec<String>),
    /// An id generated per request: a fixed prefix and exactly this many characters from `a-z0-9` (so it cannot be registered one by one; its capacity is stated in KNOWN-LIMITS).
    IdLike(String, usize),
    /// A whole number from 0 to the maximum (at most 2^53 - 1).
    Number(u64),
    /// `true` or `false`.
    Bool,
}

/// A typed record: field names and kinds. Every field is required; nothing else is allowed.
#[derive(Debug, Clone, Default)]
pub struct Schema {
    fields: Vec<(String, Kind)>,
}

impl Schema {
    /// A schema from (name, kind) pairs.
    pub fn new(fields: Vec<(&str, Kind)>) -> Schema {
        Schema {
            fields: fields
                .into_iter()
                .map(|(n, k)| (n.to_string(), k))
                .collect(),
        }
    }
}

/// A JSON object read with a hard refusal of repeated keys (the values of the fields stay `serde_json::Value`; a nested value is a wrong type anyway).
struct StrictObject(Vec<(String, serde_json::Value)>);

impl<'de> serde::Deserialize<'de> for StrictObject {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = StrictObject;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<StrictObject, A::Error> {
                let mut out: Vec<(String, serde_json::Value)> = Vec::new();
                while let Some((k, v)) = m.next_entry::<String, serde_json::Value>()? {
                    if out.iter().any(|(e, _)| *e == k) {
                        return Err(serde::de::Error::custom("duplicate key"));
                    }
                    out.push((k, v));
                }
                Ok(StrictObject(out))
            }
        }
        d.deserialize_map(V)
    }
}

fn lower_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn check_field(kind: &Kind, v: &serde_json::Value) -> Result<(), Reason> {
    use serde_json::Value;
    match kind {
        Kind::Code(list) | Kind::Id(list) => match v {
            Value::String(s) if list.iter().any(|x| x == s) => Ok(()),
            Value::String(_) => Err(Reason::BadValue),
            _ => Err(Reason::WrongType),
        },
        Kind::IdLike(prefix, n) => match v {
            Value::String(s)
                if s.strip_prefix(prefix.as_str()).is_some_and(|rest| {
                    rest.len() == *n
                        && rest
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                }) =>
            {
                Ok(())
            }
            Value::String(_) => Err(Reason::BadValue),
            _ => Err(Reason::WrongType),
        },
        Kind::Hash => match v {
            Value::String(s) if lower_hex64(s) => Ok(()),
            Value::String(_) => Err(Reason::BadValue),
            _ => Err(Reason::WrongType),
        },
        Kind::Number(max) => match v {
            Value::Number(n) => match n.as_u64() {
                Some(x) if x <= (*max).min(MAX_SAFE_INT) => Ok(()),
                _ => Err(Reason::BadValue),
            },
            _ => Err(Reason::WrongType),
        },
        Kind::Bool => match v {
            Value::Bool(_) => Ok(()),
            _ => Err(Reason::WrongType),
        },
    }
}

/// L1: check a typed body (strict JSON object) against a schema.
pub fn check_typed(schema: &Schema, body: &[u8]) -> Result<(), Reason> {
    if body.is_empty() {
        return Err(Reason::Empty);
    }
    if body.len() > MAX_BYTES {
        return Err(Reason::TooLarge);
    }
    let Ok(text) = std::str::from_utf8(body) else {
        return Err(Reason::NotText);
    };
    let obj: StrictObject = match serde_json::from_str(text) {
        Ok(o) => o,
        Err(e) if e.to_string().contains("duplicate key") => return Err(Reason::DuplicateKey),
        Err(_) => return Err(Reason::NotJson),
    };
    if obj
        .0
        .iter()
        .any(|(k, _)| !schema.fields.iter().any(|(n, _)| n == k))
    {
        return Err(Reason::UnknownField);
    }
    for (name, kind) in &schema.fields {
        let Some((_, v)) = obj.0.iter().find(|(k, _)| k == name) else {
            return Err(Reason::MissingField);
        };
        check_field(kind, v)?;
    }
    Ok(())
}

/// The pinned vocabulary: lower-case words plus exact extra tokens (closed codes, tenant ids).
#[derive(Debug, Clone, Default)]
pub struct Vocabulary {
    words: Arc<HashSet<String>>,
    /// Words of the added lists (British variants, work words), kept apart from the pinned base list.
    listed: Arc<HashSet<String>>,
    extra: HashSet<String>,
    /// Registered hyphen runs that contain a digit (lower case).
    hyphen_digit: Arc<HashSet<String>>,
    /// Registered ALL-CAPS acronyms.
    acronyms: Arc<HashSet<String>>,
    /// The closed contraction table, as `suffix<TAB>stem` (base vocabulary only).
    contractions: Arc<HashSet<String>>,
    /// Registered names (from a verified policy): accepted only as a whole word or a whole hyphen run, exactly as written.
    names: HashSet<String>,
}

impl Vocabulary {
    /// A vocabulary from words (lower-cased) and nothing else.
    pub fn from_words(words: &[&str]) -> Vocabulary {
        Vocabulary {
            words: Arc::new(words.iter().map(|w| w.to_ascii_lowercase()).collect()),
            listed: Arc::default(),
            extra: HashSet::new(),
            hyphen_digit: Arc::default(),
            acronyms: Arc::default(),
            contractions: Arc::default(),
            names: HashSet::new(),
        }
    }
    /// The same vocabulary plus exact extra tokens (closed codes and tenant ids; they may contain digits and hyphens).
    pub fn with_extra(mut self, tokens: &[&str]) -> Vocabulary {
        self.extra.extend(tokens.iter().map(|t| (*t).to_string()));
        self
    }
    /// The pinned base list shipped with the guard (about 73,000 lower-case words), plus the added lists (British variants, work words); parsed once.
    pub fn base() -> Vocabulary {
        static WORDS: OnceLock<Arc<HashSet<String>>> = OnceLock::new();
        let words = WORDS.get_or_init(|| {
            Arc::new(
                BASE_WORDS
                    .lines()
                    .filter(|l| !l.is_empty())
                    .map(str::to_string)
                    .collect(),
            )
        });
        static LISTED: OnceLock<Arc<HashSet<String>>> = OnceLock::new();
        let listed = LISTED.get_or_init(|| {
            Arc::new(
                BRITISH_VARIANTS
                    .lines()
                    .chain(WORK_WORDS.lines())
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .filter_map(|l| l.split('\t').next())
                    .map(str::to_string)
                    .collect(),
            )
        });
        static HYPHEN: OnceLock<Arc<HashSet<String>>> = OnceLock::new();
        static CONTRACTIONS_SET: OnceLock<Arc<HashSet<String>>> = OnceLock::new();
        static ACRONYMS: OnceLock<Arc<HashSet<String>>> = OnceLock::new();
        Vocabulary {
            words: Arc::clone(words),
            listed: Arc::clone(listed),
            extra: HashSet::new(),
            hyphen_digit: Arc::clone(
                HYPHEN.get_or_init(|| Arc::new(list_lines(BASE_HYPHEN_DIGIT))),
            ),
            acronyms: Arc::clone(ACRONYMS.get_or_init(|| Arc::new(list_lines(BASE_ACRONYMS)))),
            contractions: Arc::clone(
                CONTRACTIONS_SET.get_or_init(|| Arc::new(list_lines(CONTRACTIONS))),
            ),
            names: HashSet::new(),
        }
    }
    /// The same vocabulary plus registered hyphen runs that contain a digit (lower case, exact).
    pub fn with_hyphen_digit_runs(mut self, runs: &[&str]) -> Vocabulary {
        let mut set: HashSet<String> = (*self.hyphen_digit).clone();
        set.extend(runs.iter().map(|r| r.to_ascii_lowercase()));
        self.hyphen_digit = Arc::new(set);
        self
    }
    /// The same vocabulary plus registered ALL-CAPS acronyms.
    pub fn with_acronyms(mut self, acronyms: &[&str]) -> Vocabulary {
        let mut set: HashSet<String> = (*self.acronyms).clone();
        set.extend(acronyms.iter().map(|a| a.to_ascii_uppercase()));
        self.acronyms = Arc::new(set);
        self
    }
    /// Whether a whole hyphen-joined run that contains a digit is registered (in lower, Capitalised or UPPER case, nothing else).
    pub fn contains_hyphen_digit_run(&self, run: &str) -> bool {
        self.hyphen_digit.contains(&run.to_ascii_lowercase())
            && run
                .split('-')
                .filter(|p| p.bytes().all(|b| b.is_ascii_alphabetic()))
                .all(case_ok)
    }
    /// Whether an ALL-CAPS token is a registered acronym.
    pub fn contains_acronym(&self, t: &str) -> bool {
        self.acronyms.contains(t)
    }
    /// Whether a lower-case word is in the vocabulary.
    pub fn contains_word(&self, w: &str) -> bool {
        self.words.contains(w) || self.listed.contains(w)
    }
    /// The same vocabulary plus registered names (from a verified policy; the policy has already checked their shape and order).
    pub fn with_names(mut self, names: &[String]) -> Vocabulary {
        self.names.extend(names.iter().cloned());
        self
    }
    /// Whether a whole word or hyphen run is a registered name, exactly as written.
    pub fn contains_name(&self, run: &str) -> bool {
        self.names.contains(run)
    }
    /// Whether an exact extra token (closed code or tenant id) is registered.
    pub fn contains_extra(&self, t: &str) -> bool {
        self.extra.contains(t)
    }
    /// Number of words in the base part.
    pub fn word_count(&self) -> usize {
        self.words.len()
    }
    /// Whether the letters token `b[start..end]` is accepted as part of a contraction by the closed table: `ll` or `ve` directly after a listed
    /// stem and one apostrophe, or a listed negative stem directly before `'t`; in both cases the contraction must be a whole word (nothing
    /// alphanumeric, no hyphen and no further apostrophe right before or after it). The stem may be lower case or Capitalised; the suffix is lower case.
    fn contraction_ok(&self, b: &[u8], start: usize, end: usize) -> bool {
        let edge = |p: usize| b[p].is_ascii_alphanumeric() || b[p] == b'-' || b[p] == b'\'';
        let ends_word = |p: usize| p >= b.len() || !edge(p);
        let stem_case = |s: &[u8]| {
            s.iter().all(u8::is_ascii_lowercase)
                || (s[0].is_ascii_uppercase() && s[1..].iter().all(u8::is_ascii_lowercase))
        };
        let tok = &b[start..end];
        if (tok == b"ll" || tok == b"ve") && start >= 2 && b[start - 1] == b'\'' && ends_word(end) {
            let s_end = start - 1;
            let mut k = s_end;
            while k > 0 && b[k - 1].is_ascii_alphabetic() {
                k -= 1;
            }
            let stem = &b[k..s_end];
            if stem.is_empty() || (k > 0 && edge(k - 1)) || !stem_case(stem) {
                return false;
            }
            let key = format!(
                "{}\t{}",
                String::from_utf8_lossy(tok),
                String::from_utf8_lossy(stem).to_ascii_lowercase()
            );
            return self.contractions.contains(&key);
        }
        if !tok.is_empty()
            && stem_case(tok)
            && (start == 0 || !edge(start - 1))
            && end + 1 < b.len()
            && b[end] == b'\''
            && b[end + 1] == b't'
            && ends_word(end + 2)
        {
            let key = format!("n't\t{}", String::from_utf8_lossy(tok).to_ascii_lowercase());
            return self.contractions.contains(&key);
        }
        false
    }
    /// Whether `word` (letters, one apostrophe, letters) is one entry of the closed contraction table: the suffix lower case, the stem lower
    /// case or Capitalised. A negative contraction is keyed by the token before 't (don't is "n't" after "don").
    fn closed_contraction(&self, word: &[u8]) -> bool {
        let Some(p) = word.iter().position(|c| *c == b'\'') else {
            return false;
        };
        let (stem, suffix) = (&word[..p], &word[p + 1..]);
        let stem_ok = !stem.is_empty()
            && (stem.iter().all(u8::is_ascii_lowercase)
                || (stem[0].is_ascii_uppercase() && stem[1..].iter().all(u8::is_ascii_lowercase)));
        if !stem_ok || suffix.is_empty() || !suffix.iter().all(u8::is_ascii_lowercase) {
            return false;
        }
        let stem = String::from_utf8_lossy(stem).to_ascii_lowercase();
        let key = if suffix == b"t" {
            format!("n't\t{stem}")
        } else {
            format!("{}\t{stem}", String::from_utf8_lossy(suffix))
        };
        self.contractions.contains(&key)
    }
    /// Number of words in the added lists.
    pub fn listed_count(&self) -> usize {
        self.listed.len()
    }
}

/// Words with an inner apostrophe (an ASCII letter directly on both sides). Each such word is the whole run of letters and inner apostrophes
/// around it, and it passes only when it holds exactly one inner apostrophe and is one entry of the closed contraction table (suffix after
/// stem; the stem lower case or Capitalised, the suffix lower case), or when the whole word is in the base list; it must also stand alone
/// (no letter, digit, hyphen or apostrophe right before or after it). Every other apostrophe shape is an unknown word. An apostrophe at a
/// word's edge (a quote, a plural possessive) is not inner and stays an ordinary mark.
fn check_apostrophe_words(vocab: &Vocabulary, b: &[u8]) -> Result<(), Reason> {
    let inner = |k: usize| {
        b[k] == b'\''
            && k > 0
            && k + 1 < b.len()
            && b[k - 1].is_ascii_alphabetic()
            && b[k + 1].is_ascii_alphabetic()
    };
    let mut k = 0;
    while k < b.len() {
        if !inner(k) {
            k += 1;
            continue;
        }
        let mut s = k;
        while s > 0 && (b[s - 1].is_ascii_alphabetic() || inner(s - 1)) {
            s -= 1;
        }
        let mut e = k + 1;
        while e < b.len() && (b[e].is_ascii_alphabetic() || inner(e)) {
            e += 1;
        }
        let edge = |p: usize| b[p].is_ascii_alphanumeric() || b[p] == b'-' || b[p] == b'\'';
        let left_alone = s == 0 || !edge(s - 1);
        let right_alone = e >= b.len() || !edge(e);
        let word = &b[s..e];
        let marks = word.iter().filter(|c| **c == b'\'').count();
        let ok = right_alone
            && ((left_alone
                && (vocab.contains_word(&String::from_utf8_lossy(word).to_ascii_lowercase())
                    || (marks == 1 && vocab.closed_contraction(word))))
                || (marks == 1 && registered_possessive(vocab, b, s, k, e)));
        if !ok {
            return Err(Reason::UnknownWord);
        }
        k = e;
    }
    Ok(())
}

/// Whether `b[s..e]`, with its one inner apostrophe at `k`, is the possessive 's of a name registered in the signed policy: the suffix is
/// exactly `s`, and the name before the apostrophe is matched whole (with its hyphens, Mary-Jane's), standing alone on its left.
fn registered_possessive(vocab: &Vocabulary, b: &[u8], s: usize, k: usize, e: usize) -> bool {
    if e != k + 2 || b[k + 1] != b's' {
        return false;
    }
    let mut n = s;
    while n > 0 && (b[n - 1].is_ascii_alphanumeric() || b[n - 1] == b'-') {
        n -= 1;
    }
    let left_alone = n == 0 || b[n - 1] != b'\'';
    left_alone && vocab.contains_name(&String::from_utf8_lossy(&b[n..k]))
}

/// The number of digits of `tok` when it is an ordinal: 1 to 4 digits (no leading zero unless the digit is alone) directly followed by their
/// own lower-case suffix: th after 11, 12 and 13 (as the last two digits), else st after 1, nd after 2, rd after 3, and th after any other.
fn ordinal_digits(tok: &str) -> Option<usize> {
    let n = tok.bytes().take_while(u8::is_ascii_digit).count();
    let (digits, suffix) = tok.split_at(n);
    if n == 0 || n > MAX_DIGITS || (n > 1 && digits.starts_with('0')) {
        return None;
    }
    let d = digits.as_bytes();
    let last = d[n - 1];
    let teen = n >= 2 && d[n - 2] == b'1';
    let want = match last {
        b'1' if !teen => "st",
        b'2' if !teen => "nd",
        b'3' if !teen => "rd",
        _ => "th",
    };
    (suffix == want).then_some(n)
}

/// The number of digits of `run` when it is a closed slash shape: two groups of 1 or 2 digits (a fraction or a short date: 1/2, 12/05), or
/// three groups of 1 or 2, 1 or 2, and 2 or 4 digits (a date: 5/12/26, 12/05/2026). Digits and slashes only.
fn slash_digits(run: &str) -> Option<usize> {
    let groups: Vec<&str> = run.split('/').collect();
    if !groups
        .iter()
        .all(|g| !g.is_empty() && g.bytes().all(|c| c.is_ascii_digit()))
    {
        return None;
    }
    let short = |g: &&str| (1..=2).contains(&g.len());
    let ok = match groups.as_slice() {
        [a, b] => short(a) && short(b),
        [a, b, y] => short(a) && short(b) && (y.len() == 2 || y.len() == 4),
        _ => false,
    };
    ok.then(|| groups.iter().map(|g| g.len()).sum())
}

/// The number of digits of `run` when it is a clock time: an hour of 1 or 2 digits (0 to 23), minutes of exactly 2 digits (00 to 59), and
/// optionally seconds of exactly 2 digits (00 to 59). Digits and colons only.
fn clock_digits(run: &str) -> Option<usize> {
    let groups: Vec<&str> = run.split(':').collect();
    if !groups
        .iter()
        .all(|g| !g.is_empty() && g.bytes().all(|c| c.is_ascii_digit()))
    {
        return None;
    }
    let num = |g: &str| g.parse::<u32>().ok();
    let sixty = |g: &&str| g.len() == 2 && num(g).is_some_and(|v| v < 60);
    let hour = |g: &&str| (1..=2).contains(&g.len()) && num(g).is_some_and(|v| v < 24);
    let ok = match groups.as_slice() {
        [h, m] => hour(h) && sixty(m),
        [h, m, s] => hour(h) && sixty(m) && sixty(s),
        _ => false,
    };
    ok.then(|| groups.iter().map(|g| g.len()).sum())
}

/// The number of digits of `run` when it is a thousands amount: 1 to 3 digits, then one or more groups of exactly 3 digits, each after a
/// comma (1,200, 1,250,000). Digits and commas only; a dot after it is read as before.
fn thousands_digits(run: &str) -> Option<usize> {
    let groups: Vec<&str> = run.split(',').collect();
    let digits = groups
        .iter()
        .all(|g| !g.is_empty() && g.bytes().all(|c| c.is_ascii_digit()));
    let shape = groups.len() >= 2
        && (1..=3).contains(&groups[0].len())
        && groups[1..].iter().all(|g| g.len() == 3);
    (digits && shape).then(|| groups.iter().map(|g| g.len()).sum())
}

/// The punctuation a sentence needs: one mark at a time (and the three dots of an ellipsis).
fn is_punct(c: char) -> bool {
    matches!(
        c,
        '.' | ',' | ';' | ':' | '!' | '?' | '(' | ')' | '"' | '\'' | '-'
    )
}

fn case_ok(w: &str) -> bool {
    let all_lower = w.bytes().all(|c| c.is_ascii_lowercase());
    let all_upper = w.bytes().all(|c| c.is_ascii_uppercase());
    let capitalised = w.bytes().next().is_some_and(|c| c.is_ascii_uppercase())
        && w.bytes().skip(1).all(|c| c.is_ascii_lowercase());
    all_lower || all_upper || capitalised
}

/// L2: accept a free text only if every token is in the vocabulary and the shape rules hold.
pub fn check_free_text(vocab: &Vocabulary, text: &str) -> Result<(), Reason> {
    if text.trim().is_empty() {
        return Err(Reason::Empty);
    }
    if text.len() > MAX_BYTES {
        return Err(Reason::TooLarge);
    }
    for c in text.chars() {
        if !c.is_ascii() {
            return Err(Reason::NonAscii);
        }
        if c.is_ascii_control() && !matches!(c, '\n' | '\r' | '\t') {
            return Err(Reason::NotText);
        }
    }
    let b = text.as_bytes();
    check_apostrophe_words(vocab, b)?;
    let mut i = 0usize;
    let mut total_digits = 0usize; // every digit of every digit token in the text; nothing resets it
    while i < b.len() {
        let c = b[i] as char;
        if c.is_ascii_alphanumeric() {
            // a maximal run of letters, digits and inner hyphens: an exact registered token first, else its pieces
            let start = i;
            let mut j = i;
            while j < b.len()
                && ((b[j] as char).is_ascii_alphanumeric()
                    || (b[j] == b'-'
                        && j + 1 < b.len()
                        && (b[j + 1] as char).is_ascii_alphanumeric())
                    || (matches!(b[j], b'/' | b':' | b',')
                        && b[j - 1].is_ascii_digit()
                        && j + 1 < b.len()
                        && b[j + 1].is_ascii_digit()))
            {
                j += 1;
            }
            let run = &text[start..j];
            if run.contains(',') {
                // a comma between digits only inside a thousands amount (1,200, 1,250,000); its digits count in the budget
                let n = thousands_digits(run).ok_or(Reason::BadPunctuation)?;
                total_digits += n;
                if total_digits > MAX_TOTAL_DIGITS {
                    return Err(Reason::DigitBudget);
                }
                i = j;
                continue;
            }
            if run.contains(':') {
                // a colon between digits only inside a clock time (9:05, 23:59, 12:00:30); its digits count in the budget
                let n = clock_digits(run).ok_or(Reason::BadPunctuation)?;
                total_digits += n;
                if total_digits > MAX_TOTAL_DIGITS {
                    return Err(Reason::DigitBudget);
                }
                i = j;
                continue;
            }
            if run.contains('/') {
                // a slash only inside a closed digit shape (1/2, 12/05, 12/05/2026); its digits count in the budget
                let n = slash_digits(run).ok_or(Reason::BadPunctuation)?;
                total_digits += n;
                if total_digits > MAX_TOTAL_DIGITS {
                    return Err(Reason::DigitBudget);
                }
                i = j;
                continue;
            }
            if vocab.contains_name(run) {
                // a name registered in the signed policy, matched as the whole run only (its parts are not names on their own)
                i = j;
                continue;
            }
            if vocab.contains_hyphen_digit_run(run) {
                // a registered token such as covid-19 or 3-day: a word of the vocabulary, its digits are not a number
                i = j;
                continue;
            }
            if !vocab.contains_extra(run)
                && run.contains('-')
                && run.bytes().any(|x| x.is_ascii_digit())
                && run.bytes().any(|x| x.is_ascii_alphabetic())
            {
                return Err(Reason::UnknownWord); // a hyphen run that joins letters and digits and is not registered whole
            }
            let pieces: Vec<&str> = if vocab.contains_extra(run) {
                vec![run]
            } else {
                run.split('-').collect()
            };
            for tok in pieces.iter() {
                if tok.len() > MAX_TOKEN {
                    return Err(Reason::TokenTooLong);
                }
                if vocab.contains_extra(tok) {
                } else if tok.bytes().all(|x| x.is_ascii_digit()) {
                    // EG1h step A: one token holds at most four digits, and the whole text at most eight (words and marks do not reset the count)
                    if tok.len() > MAX_DIGITS {
                        return Err(Reason::DigitRun);
                    }
                    total_digits += tok.len();
                    if total_digits > MAX_TOTAL_DIGITS {
                        return Err(Reason::DigitBudget);
                    }
                } else if let Some(n) = ordinal_digits(tok) {
                    // an ordinal (1st, 22nd, 113th): its digits are a number and count in the same budget
                    total_digits += n;
                    if total_digits > MAX_TOTAL_DIGITS {
                        return Err(Reason::DigitBudget);
                    }
                } else if tok.bytes().any(|x| x.is_ascii_digit()) {
                    return Err(Reason::UnknownWord);
                } else {
                    if !case_ok(tok) {
                        return Err(Reason::OddCase);
                    }
                    let all_caps = tok.bytes().all(|x| x.is_ascii_uppercase());
                    if all_caps && vocab.contains_acronym(tok) {
                        continue; // a registered acronym is not a dictionary word and needs no dictionary entry
                    }
                    if all_caps && tok.len() > 3 {
                        return Err(Reason::OddCase); // shouted words over three letters are not acronyms
                    }
                    if !vocab.contains_word(&tok.to_ascii_lowercase()) {
                        if pieces.len() == 1 && vocab.contraction_ok(b, start, j) {
                            continue; // part of a contraction in the closed table ('ll, 've after a listed stem; a negative stem before 't)
                        }
                        return Err(Reason::UnknownWord);
                    }
                }
            }
            i = j;
            continue;
        }
        if matches!(c, ' ' | '\n' | '\r' | '\t') {
            i += 1;
            continue;
        }
        if c == '$' {
            // EG1h step B: a dollar sign only at the start of a word (after white space or at the start of the text) and directly before a digit; its digits are counted like any others
            let at_word_start = i == 0 || matches!(b[i - 1], b' ' | b'\n' | b'\r' | b'\t');
            let before_digit = i + 1 < b.len() && b[i + 1].is_ascii_digit();
            if !(at_word_start && before_digit) {
                return Err(Reason::BadPunctuation);
            }
            i += 1;
            continue;
        }
        if !is_punct(c) {
            return Err(Reason::BadPunctuation);
        }
        // the whole run of marks at once: one mark, or exactly three dots (an ellipsis); anything longer or mixed is refused
        let mut k = i;
        while k < b.len() && is_punct(b[k] as char) {
            k += 1;
        }
        let run = &b[i..k];
        if run.len() != 1 && !(run.len() == 3 && run.iter().all(|x| *x == b'.')) {
            return Err(Reason::BadPunctuation);
        }
        i = k;
    }
    Ok(())
}
