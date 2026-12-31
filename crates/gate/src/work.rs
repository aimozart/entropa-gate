//! Work records: the project's own commits, test runs, merges and releases, recorded on the node as signed, hash-only events.
//! A writer presents a signed capability token; the node checks it offline (issuer, audience, expiry, revocation) and records the event
//! only when the token's actions include `record:<event>`. The event schema has closed codes, ids, hashes and counts, and no free-text
//! field. A green commit with a failed test is refused; that the red commit a green commit names is in the ledger is not checked.
//! Approvals (request, approve, deny) are recorded in a second ledger; an approval given on a keyless human's word is accepted
//! only for the classes in [`ATTESTED_CLASSES`]. No network code.
//!
//! Files under the node directory: `work/` and `approvals/` (the two ledgers), `node.pub` (the node's public key), `work-trust.json`,
//! `work-revocations.bin`, `approvals-directory.json`, and `outbox/` (events waiting to be appended; `outbox/done/` keeps every queued event
//! once it is appended: nothing is deleted).
use crate::keys::load;
use crate::{owner, GateError, Res};
use entropa_approvals::{
    append_event, check_request, decode as decode_approval, replay, ActionClass, Actor,
    AttestationPolicy, BlockReason, Body, Directory, GateDecision, RejectReason, Role, SignedEvent,
    State,
};
use entropa_core::key_read::HeldLock;
use entropa_core::merkle::{leaf_hash, root as merkle_root};
use entropa_core::transparency_log::{decode_record, TransparencyLog};
use entropa_core::Probe;
use entropa_ledger::header::says_records_2;
use entropa_ledger::{
    decode_any, is_own_word, work_fields, BodyV2, FileStore, Found, Handle, Kind, LedgerError,
    LedgerKind, LedgerStore, OwnerNames, Severity, WordList, WorkCode, WorkMeta, WorkV2, ACTORS_V2,
    HOLDS_VERSION_2,
};
use entropa_nodecore::{
    append_record_v2_to, append_v2_to, covered_records, finish_uncovered, knows, last_record_is_of,
    open_verified, LedgerV2, NodeError, Receipt, StoreStage, SWITCH_STOPPED,
};
use entropa_tokens::{verify_a_seen, Policy, RevocationsSeen, Trust};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

/// The event types a work ledger records (closed).
pub const EVENT_TYPES: [&str; 9] = [
    "stage_accepted",
    "pr_opened",
    "pr_merged",
    "site_released",
    "red_commit",
    "green_commit",
    "test_run",
    "sealed_run",
    "finding",
];

/// The classes for which an approval given on a keyless human's word (attested) is recorded. Never deletion, spending or
/// credentials.
pub const ATTESTED_CLASSES: [ActionClass; 3] = [
    ActionClass::Publish,
    ActionClass::Merge,
    ActionClass::Deploy,
];

/// How far ahead of the node's clock an event's time may be, in seconds.
pub const MAX_AHEAD_SECS: u64 = 300;
/// Token checks: `not_before` skew, the longest token life, the oldest revocation list accepted (seconds).
const SKEW: u64 = 300;
const MAX_TTL: u64 = 31 * 86_400;
const REV_MAX_AGE: u64 = 30 * 86_400;
/// The largest request or approval event read (bytes).
pub const MAX_WORK_REQUEST: usize = 16 * 1024;

pub(crate) const WORK: &str = "work";
const APPROVALS: &str = "approvals";

/// Why a work record or approval was not written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkError {
    /// Refused, with a closed code; nothing was written.
    Refused(&'static str),
    /// The ledger could not be written; the event is kept in the outbox and is appended by [`replay_outbox`].
    Queued,
    /// A file problem outside the ledger.
    Io(String),
}

/// What an append returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkReceipt {
    /// Position in the work ledger.
    pub index: u64,
    /// Ledger size after the append.
    pub size: u64,
    /// Merkle root after the append (hex).
    pub root: String,
}

fn io<T>(m: &str) -> Res<T> {
    Err(GateError::Io(m.to_string()))
}
/// Write `dir/name` (owner-only on Unix) by replacing it whole: the bytes go to a new temporary file in the same directory, an
/// existing file is first kept as `name.prev-N` (a second link to it, so the file in force never goes missing), and the temporary
/// file is then renamed over the name and the directory synced. A failure leaves the file in force as it was; if it cannot be put
/// back, the refusal says that the new one may be in force and names it. Nothing is deleted
/// (a failed directory sync puts the kept link back over the name; a new name with nothing before it is taken out again).
fn replace_file(dir: &Path, name: &str, bytes: &[u8]) -> Res<()> {
    use std::io::Write;
    let fail = || GateError::Io("cannot write a file".into());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp = dir.join(format!(".{name}.tmp-{}-{nanos}", std::process::id()));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp).map_err(|_| fail())?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|_| fail())?;
    drop(f);
    let target = dir.join(name);
    let mut prev = None;
    if std::fs::symlink_metadata(&target).is_ok() {
        let mut n = 1u32;
        loop {
            let p = dir.join(format!("{name}.prev-{n}"));
            match std::fs::hard_link(&target, &p) {
                Ok(()) => {
                    prev = Some(p);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 100_000 => n += 1,
                Err(_) => return Err(fail()),
            }
        }
    }
    std::fs::rename(&tmp, &target).map_err(|_| fail())?;
    // the new name is made durable before the write is acknowledged; if it cannot be, the file in force goes back to what it was
    if entropa_ledger::durable::sync_dir(dir).is_err() {
        #[cfg(test)]
        rollback_hook::run();
        let put_back = match prev {
            Some(p) => std::fs::rename(p, &target),
            None => std::fs::remove_file(&target),
        };
        return Err(match put_back {
            Ok(()) => fail(),
            Err(_) => GateError::Io(format!(
                "cannot write a file, and could not undo it: the new {name} may be in force; compare it with the copies named {name}.prev-N"
            )),
        });
    }
    Ok(())
}
fn short_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// Set the node's trust for work records: the token issuer's public key, the audience tokens must name, and the subjects that may
/// write with the public handle each one writes as. Also writes the node's public key (`node.pub`) for verifiers. A node that is
/// already configured is refused: replacing its trust is [`configure_replace`], never silent.
pub fn configure(
    dir: &Path,
    issuer_pubkey_hex: &str,
    audience: &str,
    subjects: &[(&str, Handle)],
) -> Res<()> {
    configure_writers(dir, issuer_pubkey_hex, audience, &strings(subjects), false)
}

/// [`configure`] with each writer as its wire string, which may be an own word: the caller has asked [`writer_known`]. With `replace` it
/// is [`configure_replace`].
pub(crate) fn configure_writers(
    dir: &Path,
    issuer_pubkey_hex: &str,
    audience: &str,
    subjects: &[(&str, &str)],
    replace: bool,
) -> Res<()> {
    if !replace
        && CONFIGURED
            .iter()
            .any(|f| std::fs::symlink_metadata(dir.join(f)).is_ok())
    {
        return Err(GateError::Invalid(
            "already configured: replacing the trust needs --replace".into(),
        ));
    }
    write_trust(dir, issuer_pubkey_hex, audience, subjects)
}

/// [`configure`] on purpose over an existing trust: the previous files are kept as `work-trust.json.prev-N` and `node.pub.prev-N`.
pub fn configure_replace(
    dir: &Path,
    issuer_pubkey_hex: &str,
    audience: &str,
    subjects: &[(&str, Handle)],
) -> Res<()> {
    write_trust(dir, issuer_pubkey_hex, audience, &strings(subjects))
}

fn strings<'a>(subjects: &[(&'a str, Handle)]) -> Vec<(&'a str, &'static str)> {
    subjects.iter().map(|(s, h)| (*s, h.as_str())).collect()
}

/// Whether the work ledger of this node takes records by `writer`, a handle or an own word; if not, why, and which command helps.
pub(crate) fn writer_known(dir: &Path, writer: &str) -> Result<(), &'static str> {
    if ACTORS_V2.contains(&writer) {
        return Ok(());
    }
    let at = dir.join(WORK);
    let switched = owner::is_switched(&at);
    match (is_own_word(writer), switched) {
        (true, true) => {
            let rules = FileStore::open_if_there(&at)
                .ok()
                .flatten()
                .and_then(|s| owner::rules_of(&s, LedgerKind::Work).ok());
            match rules {
                Some(r) if knows(&r, WordList::Actor, writer) => Ok(()),
                Some(_) => Err("the writer is an own word that the work ledger does not define: define it first, with `entropa-gate word --ledger work --list actor`"),
                None => Err("the writer is an own word, and the work ledger that defines it cannot be read now: see `entropa-gate work verify`"),
            }
        }
        (true, false) => Err("the writer is an own word, and only a work ledger of version 2 records has those: give its names first, with `entropa-gate names --ledger work`, then define the word, with `entropa-gate word`"),
        (false, _) if Handle::parse(writer).is_none() => Err("unknown handle"),
        (false, true) => Err("the writer is a handle that version 2 records do not have: give this subject another one, with `entropa-gate work configure --replace`"),
        (false, false) => Ok(()),
    }
}

/// Whether both files [`configure`] writes are there.
pub(crate) fn is_configured(dir: &Path) -> bool {
    CONFIGURED
        .iter()
        .all(|f| std::fs::symlink_metadata(dir.join(f)).is_ok())
}
const CONFIGURED: [&str; 2] = ["work-trust.json", "node.pub"];

/// The writers this node's trust file names; none while it was never configured.
pub(crate) fn writers(dir: &Path) -> Res<Vec<String>> {
    if std::fs::symlink_metadata(dir.join("work-trust.json")).is_err() {
        return Ok(Vec::new());
    }
    node_trust(dir)
        .map(|t| t.subjects.into_values().collect())
        .ok_or_else(|| GateError::Io("work-trust.json does not read".into()))
}

fn write_trust(
    dir: &Path,
    issuer_pubkey_hex: &str,
    audience: &str,
    subjects: &[(&str, &str)],
) -> Res<()> {
    let probe = load(dir)?;
    if Trust::default().add(issuer_pubkey_hex).is_empty() {
        return Err(GateError::Invalid("issuer: not a public key".into()));
    }
    let mut s = Map::new();
    for (name, h) in subjects {
        if !short_name(name) {
            return Err(GateError::Invalid("subject: not a short name".into()));
        }
        s.insert((*name).to_string(), json!(h));
    }
    let v = trust_text(issuer_pubkey_hex, audience, s);
    replace_file(dir, "work-trust.json", v.as_bytes())?;
    replace_file(dir, "node.pub", probe.pubkey_hex().as_bytes())
}

/// The text of the trust file; `subjects` maps each name to its handle.
fn trust_text(issuer: &str, audience: &str, subjects: Map<String, Value>) -> String {
    json!({"issuer": issuer, "audience": audience, "subjects": subjects}).to_string()
}

/// Store the issuer's signed revocation list (the node refuses every token without a current one). The list must carry the
/// configured issuer's signature, checked before anything is stored or remembered. Only a list not older than the
/// newest one already set from its issuer key replaces the one in force (an equal time is taken); how new that is, is known both
/// from the time kept beside it and from the list in force itself, whichever is later. The one replaced is kept as
/// `work-revocations.bin.prev-N`; the list in force is never missing or partly written. Something that is not a revocation list
/// is refused.
pub fn set_revocations(dir: &Path, list: &[u8]) -> Res<()> {
    let mut trust = entropa_tokens::Trust::default();
    let node = node_trust(dir)
        .ok_or_else(|| GateError::Invalid("the node has no configured issuer".into()))?;
    trust.add(&node.issuer);
    let (key_id, issued_at) = entropa_tokens::signed_revocation_list_stamp(list, &trust)
        .ok_or_else(|| {
            GateError::Invalid("not a revocation list signed by the configured issuer".into())
        })?;
    // one set at a time, so two racing sets end with the newer list in force whatever their order
    let _held = revocations_lock(dir, SET_WAITS_FOR_SET)?;
    let seen = entropa_tokens::RevocationsSeen::default();
    let kept = read_newest(dir)?;
    let in_force = stamp_in_force(dir, &trust, &key_id);
    if kept.is_none() && in_force.is_err() {
        return Err(GateError::Io(format!(
            "the list in force ({IN_FORCE_FILE}) does not read and {NEWEST_FILE} is missing, so nothing says how new it was and no revocation list is taken: its owner must put back a copy of the last list the issuer issued ({IN_FORCE_FILE}.prev-N are older ones and would undo later revocations)"
        )));
    }
    for (k, t) in kept.unwrap_or_default() {
        seen.admit(&k, t)
            .map_err(|_| GateError::Io("the stored newest revocation time does not read".into()))?;
    }
    if let Ok(Some((k, t))) = in_force {
        // the kept time is the later one when a set was cut off between the two files: then it stands
        match seen.admit(&k, t) {
            Ok(()) | Err(entropa_tokens::Deny::RevocationStale) => {}
            Err(_) => {
                return Err(GateError::Io(
                    "the stored newest revocation time does not read".into(),
                ))
            }
        }
    }
    seen.admit(&key_id, issued_at).map_err(|_| {
        GateError::Invalid("the revocation list is older than the one in force".into())
    })?;
    let newest = seen
        .newest()
        .map_err(|_| GateError::Io("the stored newest revocation time does not read".into()))?;
    let text = newest_text(newest.iter().map(|(k, t)| (k.as_str(), *t)));
    // the newest time is kept before the new list takes effect
    replace_file(dir, NEWEST_FILE, text.as_bytes())?;
    replace_file(dir, IN_FORCE_FILE, list)
}

/// The revocation list in force.
const IN_FORCE_FILE: &str = "work-revocations.bin";

/// The key id and issue time of the list in force: `Ok(None)` when there is no such file, an error when there is one that does not
/// read. A list of the configured issuer (`issuer_key_id`) counts only with its signature; one of an issuer configured before cannot
/// be checked any more, and its time holds back lists of that issuer only.
fn stamp_in_force(
    dir: &Path,
    trust: &entropa_tokens::Trust,
    issuer_key_id: &str,
) -> Result<Option<(String, u64)>, ()> {
    if std::fs::symlink_metadata(dir.join(IN_FORCE_FILE))
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(None);
    }
    let bytes = read_trusted(dir, IN_FORCE_FILE).ok_or(())?;
    entropa_tokens::signed_revocation_list_stamp(&bytes, trust)
        .or_else(|| {
            entropa_tokens::revocation_list_stamp(&bytes).filter(|(k, _)| k != issuer_key_id)
        })
        .map(Some)
        .ok_or(())
}

/// The newest revocation-list issue time taken from each issuer key, kept next to the list (every command is a new process).
const NEWEST_FILE: &str = "work-revocations.newest";

/// The one written form of that file.
fn newest_text<'a>(newest: impl Iterator<Item = (&'a str, u64)>) -> String {
    newest.map(|(k, t)| format!("{k} {t}\n")).collect()
}

/// How long a record waits for a set to end. A set holds the lock for a few small writes; past this it is stopped or stuck.
const RECORD_WAITS_FOR_SET: std::time::Duration = std::time::Duration::from_secs(2);

/// How long a set waits for another one before it gives up and says so.
const SET_WAITS_FOR_SET: std::time::Duration = std::time::Duration::from_secs(10);

/// The lock every revocation-list set holds (an operating-system lock on `.revocations.lock`, released when the process ends).
/// Waits for it for `at_most`.
fn revocations_lock(dir: &Path, at_most: std::time::Duration) -> Res<HeldLock> {
    held_lock(dir, ".revocations.lock", at_most).map_err(|no| {
        GateError::Io(match no {
            NoLock::Busy => format!(
                "another process has held .revocations.lock for {} s, so the revocation list was not set: end that process (it may be stopped or stuck), then set the list again",
                at_most.as_secs()
            ),
            NoLock::Failed => "cannot take the revocation lock".into(),
        })
    })
}

/// Why a lock file of the node is not held.
pub(crate) enum NoLock {
    /// Another process held it all the time.
    Busy,
    /// It cannot be opened or locked.
    Failed,
}

/// The operating-system lock on `dir/name` (made when it is not there, for its owner only), waited for for `at_most`.
pub(crate) fn held_lock(
    dir: &Path,
    name: &str,
    at_most: std::time::Duration,
) -> Result<HeldLock, NoLock> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let at = dir.join(name);
    let f = entropa_core::key_read::open_lock(&at, || o.open(&at)).map_err(|_| NoLock::Failed)?;
    let start = std::time::Instant::now();
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(HeldLock::of(f)),
            Err(std::fs::TryLockError::WouldBlock) if start.elapsed() < at_most => {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(std::fs::TryLockError::WouldBlock) => return Err(NoLock::Busy),
            Err(std::fs::TryLockError::Error(_)) => return Err(NoLock::Failed),
        }
    }
}

/// The stored newest times: `None` when the file does not exist (a node set up before they were kept); refused when it exists
/// but is not an owner-only plain file of at most 64 KiB holding exactly the text [`newest_text`] writes (fail closed): a line cut
/// short would read as an earlier time, and an older list would be taken again. The node never writes an empty one.
fn read_newest(dir: &Path) -> Res<Option<Vec<(String, u64)>>> {
    let p = dir.join(NEWEST_FILE);
    let unreadable = || {
        GateError::Io(format!(
            "{NEWEST_FILE} does not read as the node writes it, so no revocation list is taken: its owner must put it right, one line `<key id> <time>` for each issuer key with a time not before that of the list in force ({IN_FORCE_FILE})"
        ))
    };
    match std::fs::symlink_metadata(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(unreadable()),
        Ok(_) => {}
    }
    let bytes = read_owned_file(dir, &p, Some(64 * 1024), || {}).map_err(|_| unreadable())?;
    let text = String::from_utf8(bytes).map_err(|_| unreadable())?;
    let number = |t: &str| -> Option<u64> {
        let digits = !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
        if !digits || (t.len() > 1 && t.starts_with('0')) {
            return None;
        }
        t.parse().ok()
    };
    let newest = text
        .lines()
        .map(|l| match l.split(' ').collect::<Vec<_>>().as_slice() {
            [k, t] if !k.is_empty() => number(t).map(|t| ((*k).to_string(), t)),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(unreadable)?;
    if newest.is_empty() || newest_text(newest.iter().map(|(k, t)| (k.as_str(), *t))) != text {
        return Err(unreadable());
    }
    Ok(Some(newest))
}

/// The list in force and the kept newest times to compare it with. They are read under the lock of the sets, so a record beside a set
/// is not refused by chance; a set cut off between its two files leaves the new time with the list before it, and then nothing is
/// recorded until a list is set again. Where the lock cannot be taken (a folder nobody may write to, or a set that still holds it
/// after [`RECORD_WAITS_FOR_SET`]) they are read without it: the times are read first and written first, so that can only refuse more.
/// Refused: no list (`revocation_missing`); newest times that do not read, or that lack the key of the list in force, which every set
/// writes (`revocation_invalid`). A node set up before the times were kept has no such file and compares nothing.
fn list_in_force(dir: &Path) -> Result<(Vec<u8>, RevocationsSeen), WorkError> {
    const BAD: WorkError = WorkError::Refused("revocation_invalid");
    let _held = revocations_lock(dir, RECORD_WAITS_FOR_SET).ok();
    let kept = read_newest(dir);
    let list = read_trusted(dir, IN_FORCE_FILE).ok_or(WorkError::Refused("revocation_missing"))?;
    let seen = RevocationsSeen::default();
    if let Some(kept) = kept.map_err(|_| BAD)? {
        let (key, _) = entropa_tokens::revocation_list_stamp(&list).ok_or(BAD)?;
        if !kept.iter().any(|(k, _)| *k == key) {
            return Err(BAD);
        }
        for (k, t) in &kept {
            seen.admit(k, *t).map_err(|_| BAD)?;
        }
    }
    Ok((list, seen))
}

/// Whether `s` has the form of a writer: a handle, or an own word (which the ledger may still not define).
fn is_writer(s: &str) -> bool {
    Handle::parse(s).is_some() || is_own_word(s)
}

struct NodeTrust {
    issuer: String,
    audience: String,
    /// The writer each subject writes as: a handle or an own word.
    subjects: BTreeMap<String, String>,
}
/// The largest work trust file read (bytes).
pub const MAX_TRUST_FILE: u64 = 64 * 1024;
/// The largest approvals directory read (bytes).
pub const MAX_DIRECTORY_FILE: u64 = 1024 * 1024;
/// The largest revocation list read: the most the token checks accept.
pub const MAX_REVOCATIONS_FILE: u64 = entropa_tokens::MAX_LIST_BYTES as u64;

/// One of the node's trust files (work trust, revocation list, approvals directory), read only when it is a plain file, not a
/// link, that belongs to the node directory's owner and that neither group nor others may write, and no larger than its cap
/// (a larger file is refused before it is read).
fn read_trusted(dir: &Path, name: &str) -> Option<Vec<u8>> {
    let cap = match name {
        IN_FORCE_FILE => MAX_REVOCATIONS_FILE,
        "approvals-directory.json" => MAX_DIRECTORY_FILE,
        _ => MAX_TRUST_FILE,
    };
    read_owned_file(dir, &dir.join(name), Some(cap), || {}).ok()
}
fn node_trust(dir: &Path) -> Option<NodeTrust> {
    let t = String::from_utf8(read_trusted(dir, "work-trust.json")?).ok()?;
    // exactly the fields the node writes, each once: another one would be ignored without a word
    let v = entropa_witness::strict_json::from_str(&t).ok()?;
    let fields = ["issuer", "audience", "subjects"];
    if !v.as_object()?.keys().all(|k| fields.contains(&k.as_str())) {
        return None;
    }
    let mut subjects = BTreeMap::new();
    for (k, h) in v["subjects"].as_object()? {
        let h = h.as_str().filter(|h| is_writer(h))?;
        subjects.insert(k.clone(), h.to_string());
    }
    Some(NodeTrust {
        issuer: v["issuer"].as_str()?.to_string(),
        audience: v["audience"].as_str()?.to_string(),
        subjects,
    })
}

fn empty_meta(event: WorkCode) -> WorkMeta {
    WorkMeta {
        event,
        subject: String::new(),
        token_id: String::new(),
        id: None,
        commit: None,
        other_commit: None,
        sha256: None,
        other_sha256: None,
        pr: None,
        counts: vec![],
        severity: None,
    }
}

/// One work request, read strictly: the closed event and exactly the fields that event names. Returns the work block (without the
/// writer, which the token gives) and the event time.
fn parse_request(request: &str, now: u64) -> Result<(WorkMeta, u64), WorkError> {
    const BAD: WorkError = WorkError::Refused("bad_event");
    if request.len() > MAX_WORK_REQUEST {
        return Err(BAD);
    }
    let v = entropa_witness::strict_json::from_str(request).map_err(|_| BAD)?;
    let obj = v.as_object().ok_or(BAD)?;
    let event = obj.get("event").and_then(Value::as_str).ok_or(BAD)?;
    let code = WorkCode::parse(event).ok_or(WorkError::Refused("unknown_event"))?;
    // the request's own names for the fields of each event
    let names: &[&str] = match code {
        WorkCode::StageAccepted => &["stage_id", "commit"],
        WorkCode::PrOpened => &["pr", "head_commit"],
        WorkCode::PrMerged => &["pr", "merge_commit"],
        WorkCode::SiteReleased => &["site_sha256", "commit"],
        WorkCode::RedCommit => &["commit", "branch_sha256", "failing", "total"],
        WorkCode::GreenCommit => &["commit", "red_commit", "passed", "failed"],
        WorkCode::TestRun => &["commit", "cmd_sha256", "passed", "failed", "ignored"],
        WorkCode::SealedRun => &["set_sha256", "report_sha256", "commit"],
        WorkCode::Finding => &["finding_id", "severity", "commit", "file_sha256"],
    };
    let optional: &[&str] = if code == WorkCode::Finding {
        &["commit", "file_sha256"]
    } else {
        &[]
    };
    if obj
        .keys()
        .any(|k| k != "event" && k != "ts" && !names.contains(&k.as_str()))
    {
        return Err(BAD);
    }
    if names
        .iter()
        .any(|n| !optional.contains(n) && !obj.contains_key(*n))
    {
        return Err(BAD);
    }
    let ts = match obj.get("ts") {
        None => now,
        Some(t) => t.as_u64().ok_or(BAD)?,
    };
    if ts > now.saturating_add(MAX_AHEAD_SECS) {
        return Err(WorkError::Refused("clock_ahead"));
    }
    let s = |k: &str| -> Result<Option<String>, WorkError> {
        match obj.get(k) {
            None => Ok(None),
            Some(Value::String(x)) => Ok(Some(x.clone())),
            Some(_) => Err(BAD),
        }
    };
    let n = |k: &str| -> Result<u64, WorkError> { obj.get(k).and_then(Value::as_u64).ok_or(BAD) };
    let mut m = empty_meta(code);
    match code {
        WorkCode::StageAccepted => {
            m.id = s("stage_id")?;
            m.commit = s("commit")?;
        }
        WorkCode::PrOpened => {
            m.pr = Some(n("pr")?);
            m.commit = s("head_commit")?;
        }
        WorkCode::PrMerged => {
            m.pr = Some(n("pr")?);
            m.commit = s("merge_commit")?;
        }
        WorkCode::SiteReleased => {
            m.sha256 = s("site_sha256")?;
            m.commit = s("commit")?;
        }
        WorkCode::RedCommit => {
            m.commit = s("commit")?;
            m.sha256 = s("branch_sha256")?;
            m.counts = vec![n("failing")?, n("total")?];
        }
        WorkCode::GreenCommit => {
            m.commit = s("commit")?;
            m.other_commit = s("red_commit")?;
            m.counts = vec![n("passed")?, n("failed")?];
        }
        WorkCode::TestRun => {
            m.commit = s("commit")?;
            m.sha256 = s("cmd_sha256")?;
            m.counts = vec![n("passed")?, n("failed")?, n("ignored")?];
        }
        WorkCode::SealedRun => {
            m.sha256 = s("set_sha256")?;
            m.other_sha256 = s("report_sha256")?;
            m.commit = s("commit")?;
        }
        WorkCode::Finding => {
            m.id = s("finding_id")?;
            m.severity = Some(
                s("severity")?
                    .as_deref()
                    .and_then(Severity::parse)
                    .ok_or(BAD)?,
            );
            m.commit = s("commit")?;
            m.sha256 = s("file_sha256")?;
        }
    }
    Ok((m, ts))
}

/// Record one work event (one JSON request) written under `token` at the node time `now`. Events already waiting in the outbox are
/// appended first, so the ledger keeps their order.
pub fn record_work(
    dir: &Path,
    token: &[u8],
    request: &str,
    now: u64,
) -> Result<WorkReceipt, WorkError> {
    node_dir_private(dir)?;
    let trust = node_trust(dir).ok_or(WorkError::Refused("not_configured"))?;
    let (revocations, seen) = list_in_force(dir)?;
    let mut t = Trust::default();
    t.add(&trust.issuer);
    let policy = Policy {
        audience: trust.audience.clone(),
        now,
        skew: SKEW,
        max_ttl: MAX_TTL,
        rev_max_age: REV_MAX_AGE,
    };
    // a list older than the newest one taken from its issuer key is refused (`revocation_stale`)
    let verified = verify_a_seen(token, &t, &policy, Some(&revocations), None, &seen)
        .map_err(|d| WorkError::Refused(d.as_str()))?;
    let writer = trust
        .subjects
        .get(&verified.claims.subject)
        .ok_or(WorkError::Refused("unknown_subject"))?;
    let (mut meta, ts) = parse_request(request, now)?;
    if !verified
        .claims
        .actions
        .iter()
        .any(|a| a.strip_prefix("record:") == Some(meta.event.as_str()))
    {
        return Err(WorkError::Refused("action_not_allowed"));
    }
    // said here, and not found out by an event that waits: no later try would record it
    writer_known(dir, writer).map_err(|why| WorkError::Io(why.into()))?;
    meta.subject = verified.claims.subject.clone();
    meta.token_id = verified.token_id.clone();
    if entropa_ledger::work_shape(&meta).is_err() {
        return Err(WorkError::Refused("bad_event"));
    }
    // every call that got this far counts, also one that is then a duplicate or waits; a replay of the outbox asks no more
    crate::rate::admit(dir, &verified.token_id, verified.claims.rate_cap, now)?;
    // what is kept in the outbox: the checked work block, the handle and the time (never the token)
    let pending = json!({"handle": writer, "ts": ts, "work": work_json(&meta)});
    // older events waiting in the outbox go first; if they cannot, this one waits behind them
    let mut ledger = WorkLedger::default();
    if let Err(e) = ledger.replay_outbox(dir) {
        // a ledger that takes nothing has said why itself
        if let WorkError::Io(why) = &e {
            waits(&format!(
                "older events wait, and could not be appended: {why}"
            ));
        }
        drop(ledger);
        queue(dir, &pending).map_err(not_recorded)?;
        return Err(WorkError::Queued);
    }
    // the receipt is the one the append made under the writer lock, never a later re-read
    let appended = append_pending(dir, &mut ledger, &pending, GivenBy::Caller);
    drop(ledger);
    match appended {
        Ok(Some(r)) => Ok(WorkReceipt {
            index: r.index,
            size: r.size,
            root: r.root,
        }),
        Ok(None) => Err(WorkError::Refused("duplicate_event")),
        Err(WorkError::Queued) => {
            queue(dir, &pending).map_err(not_recorded)?;
            Err(WorkError::Queued)
        }
        Err(e) => Err(e),
    }
}

/// What to say of an event that could be neither recorded nor put into the outbox.
fn not_recorded(e: WorkError) -> WorkError {
    match e {
        WorkError::Io(why) => WorkError::Io(format!(
            "the event was not recorded, nor put into the outbox, where older events may wait: {why} ('work status' says more)"
        )),
        e => e,
    }
}

fn work_json(m: &WorkMeta) -> Value {
    json!({"event": m.event.as_str(), "subject": m.subject, "token_id": m.token_id, "id": m.id, "commit": m.commit,
        "other_commit": m.other_commit, "sha256": m.sha256, "other_sha256": m.other_sha256, "pr": m.pr,
        "counts": m.counts, "severity": m.severity.map(Severity::as_str)})
}
/// The work block of an outbox entry; none when a field is missing that every event has, when a known field is neither null nor of
/// its kind, or when there is a field no event has (either would be lost without a word).
fn work_from_json(v: &Value) -> Option<WorkMeta> {
    let opt = |k: &str| v[k].as_str().map(String::from);
    let text = ["id", "commit", "other_commit", "sha256", "other_sha256"];
    if text.iter().any(|k| !v[k].is_null() && !v[k].is_string())
        || (!v["pr"].is_null() && v["pr"].as_u64().is_none())
        || !v.as_object()?.keys().all(|k| {
            text.contains(&k.as_str())
                || ["event", "subject", "token_id", "pr", "counts", "severity"]
                    .contains(&k.as_str())
        })
    {
        return None;
    }
    Some(WorkMeta {
        event: WorkCode::parse(v["event"].as_str()?)?,
        subject: opt("subject")?,
        token_id: opt("token_id")?,
        id: opt("id"),
        commit: opt("commit"),
        other_commit: opt("other_commit"),
        sha256: opt("sha256"),
        other_sha256: opt("other_sha256"),
        pr: v["pr"].as_u64(),
        counts: v["counts"]
            .as_array()?
            .iter()
            .map(Value::as_u64)
            .collect::<Option<Vec<u64>>>()?,
        severity: match &v["severity"] {
            Value::Null => None,
            s => Some(Severity::parse(s.as_str()?)?),
        },
    })
}

/// Write one pending event to the outbox under a new sequence number (synced), before any append is tried. The number is one past the
/// highest number in the outbox and in `done/`, so a gap is tolerated, and the file is created new: an existing file (another writer
/// took that number meanwhile) is never written over, the next number is tried instead.
fn queue(dir: &Path, pending: &Value) -> Result<(), WorkError> {
    use std::io::Write;
    let out = dir.join("outbox");
    let fail = || WorkError::Io("cannot write the outbox".into());
    // the outbox follows no link: a linked outbox/ or done/ would put the event somewhere outside the node, so each is
    // checked before anything is made in it
    for d in [out.clone(), out.join("done")] {
        if std::fs::symlink_metadata(&d).is_err() {
            // owner-only whatever the umask, so the check below never refuses the node's own outbox
            let mut b = std::fs::DirBuilder::new();
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
            match b.create(&d) {
                Ok(()) => {}
                // made at the same moment by another record; checked below like one that was there before
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(fail()),
            }
        }
        if !plain_dir(&d) || !owner_only_writable(dir, &d) {
            return Err(fail());
        }
    }
    // the entry in `d` with the highest number; an error where it cannot be told, or a used number could be given again
    let highest = |d: &Path| -> std::io::Result<Option<String>> {
        let names = std::fs::read_dir(d)?.map(|e| Ok(e?.file_name().into_string()));
        let names = names.collect::<std::io::Result<Vec<_>>>()?;
        Ok(names
            .into_iter()
            .flatten()
            .filter(|n| number(n).is_some())
            .max_by(|a, b| number(a).cmp(&number(b))))
    };
    // the entry is written whole under a name no replay lists, then linked under its final name: a replay never sees it
    // half written (an entry being written read as malformed would be set aside and the event lost)
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = out.join(format!(
        ".writing-{}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    // owner-only whatever the umask, so a replay never refuses the node's own entry
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let written = o.open(&tmp).and_then(|mut f| {
        #[cfg(test)]
        outbox_hook::after_create();
        f.write_all(pending.to_string().as_bytes())
            .and_then(|()| f.sync_all())
    });
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(fail());
    }
    // a number after every one there is, so that no event waits ahead of an older one; past the last number there is none
    let (Ok(waiting), Ok(done)) = (highest(&out), highest(&out.join("done"))) else {
        let _ = std::fs::remove_file(&tmp);
        return Err(WorkError::Io(
            "the entries of the outbox or of its done folder cannot be listed".into(),
        ));
    };
    let last = [waiting, done]
        .into_iter()
        .flatten()
        .max_by(|a, b| number(a).cmp(&number(b)));
    let after = |name: &str| {
        name.strip_suffix(".json")?
            .parse::<u64>()
            .ok()?
            .checked_add(1)
    };
    let Some(mut next) = last.as_deref().map_or(Some(1), after) else {
        let _ = std::fs::remove_file(&tmp);
        return Err(WorkError::Io(format!(
            "no number is left after {}",
            last.unwrap_or_default()
        )));
    };
    for _ in 0..1000 {
        let p = out.join(format!("{next:08}.json"));
        // a link is made only where no entry exists yet
        match std::fs::hard_link(&tmp, &p) {
            Ok(()) => {
                // the entry's name is made durable before it counts as queued; if it cannot be, it is taken back out
                if entropa_ledger::durable::sync_dir(&out).is_err() {
                    let _ = std::fs::remove_file(&p);
                    let _ = std::fs::remove_file(&tmp);
                    return Err(fail());
                }
                let _ = std::fs::remove_file(&tmp);
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => match next.checked_add(1) {
                Some(n) => next = n,
                None => break,
            },
            Err(_) => break,
        }
    }
    let _ = std::fs::remove_file(&tmp);
    Err(fail())
}

/// Unix: whether `p` belongs to the node directory's owner and neither group nor others may write it (the rule key files
/// follow, for writing): an outbox entry is trusted as written by the node user, so nobody else may be able to write one.
#[cfg(unix)]
fn owner_only_writable(dir: &Path, p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| owned_private(dir, &m))
}

/// Unix: `m` (of a path or of an open file) belongs to the owner of `dir` and neither group nor others may write it.
#[cfg(unix)]
fn owned_private(dir: &Path, m: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    std::fs::symlink_metadata(dir)
        .is_ok_and(|node| m.uid() == node.uid() && m.permissions().mode() & 0o022 == 0)
}

/// Other platforms have no owner check here yet, so no outbox is trusted (fail closed; work records need a key file,
/// which is refused there too).
#[cfg(not(unix))]
fn owner_only_writable(_dir: &Path, _p: &Path) -> bool {
    false
}

/// Other platforms: as [`owner_only_writable`], nothing is trusted.
#[cfg(not(unix))]
fn owned_private(_dir: &Path, _m: &std::fs::Metadata) -> bool {
    false
}

/// Unix: the node directory holds the outbox, the trust files and the ledgers; if group or others could write it, they could
/// put their own file in place of any of them, so it is refused (never changed silently: the message names the fix).
#[cfg(unix)]
fn node_dir_private(dir: &Path) -> Result<(), WorkError> {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(dir) {
        Ok(m) if m.permissions().mode() & 0o022 == 0 => Ok(()),
        Ok(_) => Err(WorkError::Io(
            "the node directory may be written by group or others; make it owner-only (chmod go-w on the node directory) and try again".into(),
        )),
        Err(_) => Err(WorkError::Io("cannot read the node directory".into())),
    }
}

/// Other platforms: no owner-only check here yet; work records need a key file, which is refused there anyway.
#[cfg(not(unix))]
fn node_dir_private(_dir: &Path) -> Result<(), WorkError> {
    Ok(())
}

/// Whether `p` is a directory itself, not a link to one.
fn plain_dir(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_dir())
}

/// An outbox entry's text, read only when it is a plain file (not a link) no larger than a whole event, which no honest
/// entry reaches (its work block goes into one signed event). `InvalidData` when it is not such a file.
fn read_entry(dir: &Path, p: &Path) -> std::io::Result<Option<String>> {
    let b = read_owned_file(dir, p, Some(entropa_ledger::MAX_EVENT_BYTES as u64), || {})?;
    String::from_utf8(b)
        .map(Some)
        .map_err(|_| std::io::ErrorKind::InvalidData.into())
}

/// Reads `p` only if it is a plain file (not a link), no larger than `cap` when there is one, and writable by the owner of
/// `dir` alone. Refused: `InvalidData` (not a plain file, too large) or `PermissionDenied` (others may write it). The checks
/// are made on the file as opened and the bytes read from that same open file, so a file put in place of `p` after it was
/// opened is never read; a link at `p` is refused before it is opened. `between` runs after the open and before the checks
/// (tests swap the path there).
pub(crate) fn read_owned_file(
    dir: &Path,
    p: &Path,
    cap: Option<u64>,
    between: impl FnOnce(),
) -> std::io::Result<Vec<u8>> {
    if !std::fs::symlink_metadata(p)?.file_type().is_file() {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let f = std::fs::File::open(p)?;
    between();
    let m = f.metadata()?;
    if !m.is_file() || cap.is_some_and(|c| m.len() > c) {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    if !owned_private(dir, &m) {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    read_capped(f, cap)
}

/// All of `f`, refused as `InvalidData` past `cap`.
fn read_capped(f: std::fs::File, cap: Option<u64>) -> std::io::Result<Vec<u8>> {
    let mut b = Vec::new();
    match cap {
        Some(c) => {
            std::io::Read::read_to_end(&mut std::io::Read::take(f, c + 1), &mut b)?;
            if b.len() as u64 > c {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
        }
        None => {
            std::io::Read::read_to_end(&mut { f }, &mut b)?;
        }
    }
    Ok(b)
}

/// Test builds only: a point in [`queue`] after an outbox entry exists and before it is written, where a test can run
/// something (another command's replay, say). Not compiled outside `cargo test`.
/// Files the node writes whole (trust, revocations, approvals directory, node key id) and outbox entries are made durable:
/// after the new name is put in place the directory is synced, and a failed directory sync refuses and leaves things as they
/// were. No power-loss rig exists: the ledger's test seam records the directory syncs and can fail the next one.
#[cfg(all(test, unix))]
mod durable_tests {
    use super::*;
    use entropa_ledger::durable::seam;

    #[test]
    fn gd1_a_replaced_file_has_its_directory_synced() {
        let t = tempfile::tempdir().unwrap();
        let c0 = seam::count();
        replace_file(t.path(), "f.json", b"one").unwrap();
        assert_eq!(
            seam::count() - c0,
            1,
            "a new file's name is not made durable"
        );
        let c1 = seam::count();
        replace_file(t.path(), "f.json", b"two").unwrap();
        assert_eq!(
            seam::count() - c1,
            1,
            "a replaced file's name is not made durable"
        );
        assert_eq!(std::fs::read(t.path().join("f.json")).unwrap(), b"two");
    }

    #[test]
    fn gd2_a_queued_outbox_entry_has_its_directory_synced() {
        let t = tempfile::tempdir().unwrap();
        queue(t.path(), &serde_json::json!({"x": 1})).unwrap();
        let c0 = seam::count();
        queue(t.path(), &serde_json::json!({"x": 2})).unwrap();
        assert_eq!(
            seam::count() - c0,
            1,
            "a queued entry's name is not made durable"
        );
    }

    #[test]
    fn gd3_a_failed_directory_sync_refuses_the_replace_and_keeps_the_file_in_force() {
        let t = tempfile::tempdir().unwrap();
        replace_file(t.path(), "f.json", b"one").unwrap();
        seam::fail_next();
        assert!(
            replace_file(t.path(), "f.json", b"two").is_err(),
            "a replace was acknowledged though its name may not be durable"
        );
        assert_eq!(std::fs::read(t.path().join("f.json")).unwrap(), b"one");
    }

    #[test]
    fn gd3b_when_the_old_file_cannot_be_put_back_the_refusal_names_the_file_that_may_be_in_force() {
        let refusal = |r: Res<()>| match r {
            Err(GateError::Io(m)) => m,
            other => panic!("{other:?}"),
        };
        let t = tempfile::tempdir().unwrap();
        // put back: the plain refusal, as before
        replace_file(t.path(), "f.json", b"one").unwrap();
        seam::fail_next();
        let plain = refusal(replace_file(t.path(), "f.json", b"two"));
        assert_eq!(plain, "cannot write a file");
        // the kept copy is gone when it is needed
        let kept = t.path().join("f.json.prev-1");
        super::rollback_hook::set(move || {
            std::fs::rename(&kept, kept.with_extension("x")).unwrap()
        });
        seam::fail_next();
        let m = refusal(replace_file(t.path(), "f.json", b"two"));
        assert_eq!(std::fs::read(t.path().join("f.json")).unwrap(), b"two");
        assert!(m.contains("f.json") && m.contains("may be in force"), "{m}");
        // nothing was there before, and the new file cannot be taken out again
        let (new, away) = (t.path().join("g.json"), t.path().join("away"));
        super::rollback_hook::set(move || {
            std::fs::rename(&new, &away).unwrap();
            std::fs::create_dir(&new).unwrap();
        });
        seam::fail_next();
        let m = refusal(replace_file(t.path(), "g.json", b"new"));
        assert!(m.contains("g.json") && m.contains("may be in force"), "{m}");
    }

    #[test]
    fn gd4_a_failed_directory_sync_refuses_the_entry_and_queues_nothing() {
        let t = tempfile::tempdir().unwrap();
        queue(t.path(), &serde_json::json!({"x": 1})).unwrap();
        let before = pending_files(t.path()).len();
        seam::fail_next();
        assert!(
            queue(t.path(), &serde_json::json!({"x": 2})).is_err(),
            "an entry was acknowledged though its name may not be durable"
        );
        assert_eq!(
            pending_files(t.path()).len(),
            before,
            "an unacknowledged entry was left queued"
        );
    }
}

/// Tests only: something done once between a failed directory sync and the roll-back of a replaced file.
#[cfg(test)]
mod rollback_hook {
    use std::cell::RefCell;
    type Hook = Box<dyn FnOnce()>;
    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }
    pub fn set(f: impl FnOnce() + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }
    pub fn run() {
        if let Some(f) = HOOK.with(|h| h.borrow_mut().take()) {
            f();
        }
    }
}

#[cfg(test)]
pub(crate) mod outbox_hook {
    use std::cell::RefCell;

    thread_local! {
        static AFTER_CREATE: RefCell<Option<Box<dyn FnMut()>>> = RefCell::new(None);
        static TWO_NAMES: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
        static TWO_STEPS_ONLY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Called where an entry on its way out of the queue has both its names.
    pub(crate) fn two_names() {
        TWO_NAMES.with(|c| c.set(c.get() + 1));
    }

    /// How often that was so in this thread since the last call.
    pub(crate) fn take_two_names() -> u32 {
        TWO_NAMES.with(|c| c.replace(0))
    }

    /// Act as on a file system that does not know a rename that replaces nothing.
    pub(crate) fn set_two_steps_only(on: bool) {
        TWO_STEPS_ONLY.with(|c| c.set(on));
    }

    pub(crate) fn two_steps_only() -> bool {
        TWO_STEPS_ONLY.with(std::cell::Cell::get)
    }

    pub(crate) fn set(f: Option<Box<dyn FnMut()>>) {
        AFTER_CREATE.with(|c| *c.borrow_mut() = f);
    }

    pub(crate) fn after_create() {
        let f = AFTER_CREATE.with(|c| c.borrow_mut().take());
        if let Some(mut f) = f {
            f();
        }
    }
}

fn pending_files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir.join("outbox"))
        .map(|it| {
            it.filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .is_some_and(|n| number(&n.to_string_lossy()).is_some())
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// The identity of a work event: who wrote it, when, and the whole work block. Two records with the same identity are one event, also
/// when one is of version 1 and the other of version 2.
fn event_key(writer: &str, ts: u64, meta: &WorkMeta) -> String {
    format!("{writer}|{ts}|{}", work_json(meta))
}

/// Who gives an event to the ledger. For both, only a record under a checkpoint holds an event: one that a stopped writer left without
/// its checkpoint is set aside by the next append, and its caller was never told that it was recorded.
#[derive(Clone, Copy, PartialEq, Eq)]
enum GivenBy {
    /// The outbox. A record without a checkpoint that does not decode is set aside as well: the event is still in the outbox.
    Outbox,
    /// The caller of `work record`. Such a record is an error: it might hold anything, and a person has to look.
    Caller,
}

/// The work ledger as one call uses it: opened for writing, read and checked whole once, at the call's first append, and then held
/// open (with its writer lock) for every later append of the same call.
#[derive(Default)]
struct WorkLedger {
    /// The node's signer and its key id.
    signer: Option<(Probe, String)>,
    open: Option<OpenLedger>,
}

/// The writer of the version the ledger holds.
enum Writer {
    V1(FileStore),
    V2(LedgerV2),
}

impl Writer {
    fn open(at: &Path, pubkey_hex: &str) -> Result<Writer, LedgerError> {
        let version_2 = || says_records_2(at).unwrap_or(false);
        let v2 = || LedgerV2::open(at, is_work, pubkey_hex).map(Writer::V2);
        if version_2() {
            return v2();
        }
        match FileStore::open_to_append_as(at, pubkey_hex) {
            // switched by another program since it was looked at
            Err(LedgerError::Verify(m)) if m == HOLDS_VERSION_2 && version_2() => v2(),
            Err(LedgerError::Verify(m)) if m == HOLDS_VERSION_2 => {
                let why = entropa_ledger::header_is_lost(at).map_or(m, String::from);
                Err(LedgerError::Verify(why))
            }
            r => r.map(Writer::V1),
        }
    }
    fn store(&self) -> &FileStore {
        match self {
            Writer::V1(s) => s,
            Writer::V2(l) => l.store(),
        }
    }
}
fn is_work(k: Kind) -> bool {
    k == Kind::WorkEvent
}

/// An open work store with the events it holds.
struct OpenLedger {
    writer: Writer,
    /// Each event's identity and the first record that holds it, up to the first record that does not decode.
    events: HashMap<String, usize>,
    /// The first record that does not decode, if there is one.
    undecodable: Option<usize>,
}

impl OpenLedger {
    /// Opens it for the node's key `pubkey_hex`. What a ledger under another key's checkpoint holds is not asked for either.
    fn open(dir: &Path, pubkey_hex: &str) -> Result<OpenLedger, WorkError> {
        let writer =
            Writer::open(&dir.join(WORK), pubkey_hex).map_err(|e| match e {
                // more than one record without a checkpoint, or a last one of another key: waiting does not help, a person has to look
                LedgerError::Verify(m) => WorkError::Io(NodeError::Verify(m).to_string()),
                LedgerError::Corrupt(m) => waits(&format!(
                    "its records.log or checkpoints.log is damaged ({m}), which does not pass by itself: see `work verify`"
                )),
                // busy, or not to be written now: that may pass by itself
                _ => WorkError::Queued,
            })?;
        // said when it is done, whatever becomes of the event this was opened for
        say_lines(writer.store().repairs());
        let mut l = OpenLedger {
            writer,
            events: HashMap::new(),
            undecodable: None,
        };
        for i in 0..l.writer.store().len() {
            let ev = l
                .writer
                .store()
                .record(i)
                .and_then(|rec| decode_record(&rec).ok())
                .and_then(|(payload, _)| decode_any(&payload).ok());
            let Some(ev) = ev else {
                l.undecodable = Some(i);
                break;
            };
            if let Some((writer, w)) = ev.work() {
                let key = event_key(writer, ev.ts(), w);
                l.events.entry(key).or_insert(i);
            }
        }
        Ok(l)
    }

    /// Whether a record under a checkpoint already holds this event (same writer handle, time and work block). An event not found
    /// is an error when a record that does not decode might hold it (see [`GivenBy`]).
    fn holds(&self, key: &str, by: GivenBy) -> Result<bool, WorkError> {
        let covered = covered_records(self.writer.store());
        if self.events.get(key).is_some_and(|i| *i < covered) {
            return Ok(true);
        }
        match self.undecodable {
            Some(i) if i < covered || by == GivenBy::Caller => {
                Err(WorkError::Io("the work ledger does not decode".into()))
            }
            _ => Ok(false),
        }
    }

    /// Append one event under a checkpoint. The append sets aside the records no checkpoint covers, so they are forgotten here too.
    fn append(
        &mut self,
        signer: &Probe,
        key_id: &str,
        (writer, ts, meta): (&str, u64, WorkMeta),
        key: String,
    ) -> Result<Receipt, NodeError> {
        let covered = covered_records(self.writer.store());
        let uncovered = covered < self.writer.store().len();
        let r = match &mut self.writer {
            Writer::V1(store) => {
                let handle = Handle::parse(writer).ok_or_else(|| {
                    NodeError::Invalid("a version 1 ledger has no own words".into())
                })?;
                let fields = work_fields(meta, handle, key_id, ts)
                    .map_err(|_| NodeError::Io("an outbox entry is malformed".into()))?;
                last_record_is_of(store, is_work)?;
                append_v2_to(store, signer, &fields)?
            }
            Writer::V2(l) => {
                let whose = l.names().map(OwnerNames::whose);
                let work = WorkV2 {
                    whose: whose.ok_or_else(|| NodeError::Verify(SWITCH_STOPPED.into()))?,
                    actor: writer.to_string(),
                    work: meta,
                };
                l.append(signer, ts, BodyV2::Work(work))?
            }
        };
        if uncovered {
            self.events.retain(|_, i| *i < covered);
            self.undecodable = self.undecodable.filter(|i| *i < covered);
        }
        self.events.insert(key, covered);
        Ok(r)
    }
}

/// Say on stderr, in one line each, what was moved out of a ledger file. A stderr that takes nothing never
/// stops the append (the writer lock is held here).
fn say_lines(lines: &[String]) {
    use std::io::Write;
    for line in lines {
        let _ = writeln!(std::io::stderr(), "ledger: {line}");
    }
}

/// Append one checked pending event (work block, handle, time) to the work ledger, unless the ledger already holds it: `Some`
/// receipt when appended, `None` when it was already there (nothing written). The check, the append and the receipt happen under
/// one hold of the writer lock, so two writers never append one event twice and a receipt always names its own record. A store
/// that cannot be opened (another writer holds it) or written gives `Queued`.
fn append_pending(
    dir: &Path,
    ledger: &mut WorkLedger,
    v: &Value,
    by: GivenBy,
) -> Result<Option<Receipt>, WorkError> {
    let malformed = || WorkError::Io("an outbox entry is malformed".into());
    if ledger.signer.is_none() {
        let probe = load(dir).map_err(|e| WorkError::Io(e.to_string()))?;
        let key_id = entropa_approvals::key_id(&probe.pubkey_hex());
        ledger.signer = Some((probe, key_id));
    }
    let Some((probe, key_id)) = &ledger.signer else {
        return Err(malformed());
    };
    let meta = work_from_json(&v["work"]).ok_or_else(malformed)?;
    let writer = v["handle"]
        .as_str()
        .filter(|h| is_writer(h))
        .ok_or_else(malformed)?;
    let ts = v["ts"].as_u64().ok_or_else(malformed)?;
    let key = event_key(writer, ts, &meta);
    let open = match &mut ledger.open {
        Some(o) => o,
        none => none.insert(OpenLedger::open(dir, &probe.pubkey_hex())?),
    };
    if open.holds(&key, by)? {
        return Ok(None);
    }
    match open.append(probe, key_id, (writer, ts, meta), key) {
        Ok(r) => {
            say_lines(&r.set_aside);
            Ok(Some(r))
        }
        Err(NodeError::Store(StoreStage::Open | StoreStage::Append, _)) => Err(WorkError::Queued),
        Err(e) => Err(WorkError::Io(e.to_string())),
    }
}

/// `Queued`, with the reason said on stderr in one line: for a ledger that waiting does not help.
fn waits(why: &str) -> WorkError {
    use std::io::Write;
    let _ = writeln!(
        std::io::stderr(),
        "the work ledger takes no event now: {why}"
    );
    WorkError::Queued
}

/// What the outbox holds: the events waiting to be appended, and the entries set aside in `outbox/stuck/` because they can never be
/// appended (file name, closed reason). Nothing set aside is deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxStatus {
    /// Events waiting in the outbox.
    pub pending: usize,
    /// Entries set aside: file name and reason (`malformed`), sorted by name.
    pub stuck: Vec<(String, &'static str)>,
    /// Entries a stopped command left half written (`.writing-*`, older than an hour). No replay reads them.
    pub unfinished: usize,
}

/// The outbox's waiting events and the entries set aside (see [`OutboxStatus`]). An outbox that cannot be looked into counts as
/// empty here; [`look_into_outbox`] says so instead.
pub fn outbox_status(dir: &Path) -> OutboxStatus {
    look_into_outbox(dir).unwrap_or(OutboxStatus {
        pending: 0,
        stuck: Vec::new(),
        unfinished: 0,
    })
}

/// The outbox's waiting events and the entries set aside, or why they cannot be told: the outbox or `stuck/` cannot be opened or is
/// not a plain directory, or the outbox holds something of its own that no replay looks into (a directory, or a file that is not
/// named by a number). No outbox at all is an empty one.
pub fn look_into_outbox(dir: &Path) -> Result<OutboxStatus, WorkError> {
    if !dir.is_dir() {
        return Err(WorkError::Io("cannot read the node directory".into()));
    }
    let (mut pending, mut unfinished, mut unread) = (0, 0, Vec::new());
    for e in entries(&dir.join("outbox"))? {
        let name = e.file_name();
        let file = e.file_type().is_ok_and(|t| t.is_file());
        if number(&name.to_string_lossy()).is_some() {
            pending += 1;
        } else if file && name.to_string_lossy().starts_with(".writing-") {
            unfinished += usize::from(is_old(&e));
        } else if name != "done" && name != "stuck" {
            unread.push(name);
        }
    }
    unread.sort();
    if let Some(name) = unread.first() {
        // the name is somebody else's text: shown escaped
        return Err(WorkError::Io(format!(
            "the outbox holds something that no replay looks into: {}",
            name.to_string_lossy().escape_debug()
        )));
    }
    let mut stuck: Vec<(String, &'static str)> = entries(&dir.join("outbox/stuck"))?
        .iter()
        .map(|e| (e.file_name().to_string_lossy().into_owned(), "malformed"))
        .collect();
    stuck.sort();
    Ok(OutboxStatus {
        pending,
        stuck,
        unfinished,
    })
}

/// Whether an entry was last written more than an hour ago (or is dated as far ahead): nobody is writing it any more. One that went
/// away meanwhile was finished.
fn is_old(e: &std::fs::DirEntry) -> bool {
    e.metadata().and_then(|m| m.modified()).is_ok_and(|t| {
        t.elapsed().unwrap_or_else(|ahead| ahead.duration()) > std::time::Duration::from_secs(3600)
    })
}

/// What lies in `d`, one of the outbox's directories; nothing when there is no `d`, an error when it cannot be told.
fn entries(d: &Path) -> Result<Vec<std::fs::DirEntry>, WorkError> {
    let unread = |_| WorkError::Io("cannot read the outbox".into());
    match std::fs::symlink_metadata(d) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(unread(e)),
        Ok(m) if !m.file_type().is_dir() => {
            return Err(WorkError::Io("the outbox is not a plain directory".into()))
        }
        Ok(_) => {}
    }
    std::fs::read_dir(d)
        .and_then(Iterator::collect)
        .map_err(unread)
}

/// Whether a pending entry has every part an append needs, in the shape its event needs, and nothing the node does not write.
fn well_formed(v: &Value) -> bool {
    let known = |k: &String| ["handle", "ts", "work"].contains(&k.as_str());
    if !v.as_object().is_some_and(|o| o.keys().all(known)) {
        return false;
    }
    let Some(meta) = work_from_json(&v["work"]) else {
        return false;
    };
    v["handle"].as_str().is_some_and(is_writer)
        && v["ts"].as_u64().is_some()
        && entropa_ledger::work_shape(&meta).is_ok()
}

/// The number of events waiting in the outbox.
pub fn outbox_pending(dir: &Path) -> usize {
    pending_files(dir).len()
}

/// Renames `p` to `to` in one step if nothing has that name; `None` where the system or the file system has no such step.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rename_to_free(p: &Path, to: &Path) -> Option<std::io::Result<()>> {
    use rustix::fs::{renameat_with, RenameFlags, CWD};
    use rustix::io::Errno;
    #[cfg(test)]
    if outbox_hook::two_steps_only() {
        return None;
    }
    match renameat_with(CWD, p, CWD, to, RenameFlags::NOREPLACE) {
        Err(e) if [Errno::INVAL, Errno::NOSYS, Errno::NOTSUP].contains(&e) => None,
        done => Some(done.map_err(Into::into)),
    }
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn rename_to_free(_p: &Path, _to: &Path) -> Option<std::io::Result<()>> {
    None
}

/// Moves the outbox entry `p` into `folder` under its own name, or, where that name is taken by something else, under that name with a
/// number after it: nothing there is ever replaced. It has one name at every moment where the system knows a rename that replaces
/// nothing; elsewhere a file has both names between two steps, and a move that was stopped there is finished by the next one.
fn move_into(p: &Path, folder: &Path) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    let what = std::fs::symlink_metadata(p)?;
    let name = p.file_name().unwrap_or_default();
    for n in 0..1000 {
        let mut to = name.to_os_string();
        if n > 0 {
            to.push(format!(".{n}"));
        }
        let to = folder.join(to);
        match rename_to_free(p, &to) {
            None => {}
            Some(Ok(())) => return Ok(()),
            // stopped between the two steps below, by this program or an older one
            Some(Err(e)) if e.kind() == ErrorKind::AlreadyExists && same_file(p, &to) => {
                return std::fs::remove_file(p);
            }
            Some(Err(e)) if e.kind() == ErrorKind::AlreadyExists => continue,
            Some(Err(e)) => return Err(e),
        }
        if what.is_dir() {
            // a directory cannot be linked; renaming one replaces no file and no directory that holds anything
            match std::fs::symlink_metadata(&to) {
                Err(e) if e.kind() == ErrorKind::NotFound => return std::fs::rename(p, to),
                _ => continue,
            }
        }
        match std::fs::hard_link(p, &to) {
            Ok(()) => {}
            // a move that was stopped between its two steps, or one that another writer is making
            Err(e) if e.kind() == ErrorKind::AlreadyExists && same_file(p, &to) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
        #[cfg(test)]
        outbox_hook::two_names();
        return std::fs::remove_file(p);
    }
    Err(Error::from(ErrorKind::AlreadyExists))
}

/// Unix: whether both names are of one file.
#[cfg(unix)]
fn same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let id = |p: &Path| p.symlink_metadata().map(|m| (m.dev(), m.ino())).ok();
    id(a).is_some() && id(a) == id(b)
}

/// Other platforms: not told, so a second name is made; no outbox is trusted there (see `owner_only_writable`).
#[cfg(not(unix))]
fn same_file(_a: &Path, _b: &Path) -> bool {
    false
}

/// The number an outbox entry is named by, `<digits>.json`, in a form that sorts as numbers do, however many digits it has.
fn number(name: &str) -> Option<(usize, &str)> {
    let digits = name.strip_suffix(".json")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let digits = digits.trim_start_matches('0');
    Some((digits.len(), digits))
}

/// Append every event waiting in the outbox, in order; returns how many were appended. An event is moved to `outbox/done/` only after
/// its record and checkpoint are written; a failed append leaves it (and every later one) waiting. An event the ledger already holds
/// under a checkpoint (its move to `done/` failed after the append) is not appended again, only moved; one whose record a stop left
/// without a checkpoint is appended again. An entry that can never be appended (not JSON,
/// or not the shape of a work event) is moved to `outbox/stuck/`, named by [`outbox_status`], and the later events go on. An outbox
/// that cannot be read is an error, never "nothing waited"; what lies in it that no replay looks into is told by
/// [`look_into_outbox`].
pub fn replay_outbox(dir: &Path, _now: u64) -> Result<usize, WorkError> {
    WorkLedger::default().replay_outbox(dir)
}

impl WorkLedger {
    /// [`replay_outbox`] into this ledger, which the caller may go on to append to.
    fn replay_outbox(&mut self, dir: &Path) -> Result<usize, WorkError> {
        node_dir_private(dir)?;
        let out = dir.join("outbox");
        // the outbox and its done/ and stuck/ directories, where they exist, follow no link
        for d in [out.clone(), out.join("done"), out.join("stuck")] {
            if std::fs::symlink_metadata(&d).is_ok() && !plain_dir(&d) {
                return Err(WorkError::Io("the outbox is not a plain directory".into()));
            }
            if std::fs::symlink_metadata(&d).is_ok() && !owner_only_writable(dir, &d) {
                return Err(WorkError::Io("the outbox may be written by others".into()));
            }
        }
        let mut n = 0;
        let mut waiting: Vec<PathBuf> = entries(&out)?.iter().map(|e| e.path()).collect();
        waiting.retain(|p| {
            p.file_name()
                .is_some_and(|n| number(&n.to_string_lossy()).is_some())
        });
        // by number, then by name
        waiting.sort_by(|a, b| {
            let name = |p: &'_ Path| p.file_name().map(|n| n.to_string_lossy().into_owned());
            let (x, y) = (name(a).unwrap_or_default(), name(b).unwrap_or_default());
            number(&x).cmp(&number(&y)).then(x.cmp(&y))
        });
        for p in waiting {
            // an entry anyone but the node user could have written is not replayed (it stays where it is)
            if std::fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_file())
                && !owner_only_writable(dir, &p)
            {
                return Err(WorkError::Io(
                    "an outbox entry may be written by others".into(),
                ));
            }
            let text = match read_entry(dir, &p) {
                Ok(t) => t,
                // replaced since the check above by one others may write: refused like it
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    return Err(WorkError::Io(
                        "an outbox entry may be written by others".into(),
                    ))
                }
                // another writer replayed it meanwhile
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                // a link, not a plain file, or larger than any event: set aside unread, like a malformed entry
                Err(e) if e.kind() == std::io::ErrorKind::InvalidData => None,
                Err(_) => return Err(WorkError::Io("cannot read the outbox".into())),
            };
            // strict, as the trust file: of a key given twice one value would be dropped before the event is signed
            let v = match text.as_deref().map(entropa_witness::strict_json::from_str) {
                Some(Ok(v)) if well_formed(&v) => v,
                _ => {
                    let aside = dir.join("outbox/stuck");
                    let mut b = std::fs::DirBuilder::new();
                    // owner-only whatever the umask, so the next replay never refuses it
                    #[cfg(unix)]
                    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
                    b.recursive(true)
                        .create(&aside)
                        .and_then(|()| move_into(&p, &aside))
                        .map_err(|_| {
                            WorkError::Io("cannot set a malformed outbox entry aside".into())
                        })?;
                    continue;
                }
            };
            let appended = append_pending(dir, self, &v, GivenBy::Outbox)?.is_some();
            match move_into(&p, &dir.join("outbox/done")) {
                Ok(()) => {}
                // another writer moved it after it was appended once (the check above is under the writer lock)
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(WorkError::Io("cannot move an outbox entry to done".into())),
            }
            n += usize::from(appended);
        }
        Ok(n)
    }
}

/// The largest `node.pub` read; the key it holds is under 4 KiB of text.
const MAX_NODE_PUB: u64 = 64 * 1024;

fn node_pub(dir: &Path) -> Res<String> {
    // a regular file only: a named pipe there would be waited for
    let text = entropa_core::key_read::open_regular(&dir.join("node.pub"))
        .and_then(|f| read_capped(f, Some(MAX_NODE_PUB)))
        .ok()
        .and_then(|b| String::from_utf8(b).ok());
    match text {
        Some(s) => Ok(s.trim().to_string()),
        None => io("no node public key (node.pub)"),
    }
}
/// The fingerprint of the work ledger's log key, from `node.pub`: the first 16 hex digits of BLAKE3 over the public key (the
/// `key_id` a pin names).
pub fn log_key_id(dir: &Path) -> Res<String> {
    Ok(entropa_approvals::key_id(&node_pub(dir)?))
}
fn ledger_root(store: &FileStore, size: usize) -> Option<String> {
    let mut leaves = Vec::with_capacity(size);
    for i in 0..size {
        leaves.push(leaf_hash(&store.record(i)?));
    }
    if leaves.is_empty() {
        return Some(String::new());
    }
    merkle_root(&leaves).map(hex::encode)
}

/// Re-read the work ledger and check every record and checkpoint signature and every checkpoint against the records, and that no
/// event is recorded twice: `OK records=N checkpoints=M root=R`.
pub fn verify_work(dir: &Path) -> Res<String> {
    open_verified_work(dir).map(|(line, _)| line)
}

/// [`verify_work`], and the store the line is about: everything else said about the ledger is read from it, never from a second
/// opening, which may show records a writer has added since. `None` only while there is no work ledger yet.
fn open_verified_work(dir: &Path) -> Res<(String, Option<FileStore>)> {
    let pubkey = node_pub(dir)?;
    let (line, store) =
        open_verified(dir, WORK, |k| k == Kind::WorkEvent, &pubkey).map_err(|e| match e {
            NodeError::Store(StoreStage::Open, m) => crate::node::does_not_open(&m),
            NodeError::Verify(m) => GateError::Verify(m),
            other => GateError::Io(other.to_string()),
        })?;
    crate::node::say_newer(store.as_ref());
    let root = match &store {
        Some(s) => {
            let undecodable = || GateError::Verify("undecodable".into());
            let mut seen = std::collections::BTreeSet::new();
            for i in 0..s.len() {
                let rec = s.record(i).ok_or_else(undecodable)?;
                let (payload, _) = decode_record(&rec).map_err(|_| undecodable())?;
                let ev = decode_any(&payload).map_err(|_| undecodable())?;
                // every record fits this ledger (verified above): one without a work block is the owner's
                let Some((writer, w)) = ev.work() else {
                    continue;
                };
                if !seen.insert(event_key(writer, ev.ts(), w)) {
                    return Err(GateError::Verify(format!(
                        "record {i}: the same work event is recorded twice"
                    )));
                }
            }
            ledger_root(s, s.len()).unwrap_or_default()
        }
        None => String::new(),
    };
    Ok((format!("{line} root={root}"), store))
}

/// [`verify_work`], or [`verify_extends`] when a size and a root are given, and for a ledger of version 2 records a second line: the
/// names in force, and whose words they are.
pub(crate) fn verify_and_names(dir: &Path, extends: Option<(u64, &str)>) -> Res<String> {
    let (line, store) = match extends {
        None => open_verified_work(dir)?,
        Some((size, root)) => extends_verified(dir, size, root).map(|(l, s)| (l, Some(s)))?,
    };
    let Some(store) = store else { return Ok(line) };
    let rules = owner::rules_of(&store, LedgerKind::Work)?;
    Ok(match owner::names_line(&rules, &log_key_id(dir)?) {
        Some(names) => format!("{line}\n{names}"),
        None => line,
    })
}

/// Verify the work ledger and check that its first `size` records still have the Merkle root `root_hex` (the ledger extends the one
/// verified before).
pub fn verify_extends(dir: &Path, size: u64, root_hex: &str) -> Res<String> {
    extends_verified(dir, size, root_hex).map(|(line, _)| line)
}

fn extends_verified(dir: &Path, size: u64, root_hex: &str) -> Res<(String, FileStore)> {
    let (line, store) = open_verified_work(dir)?;
    let store = store.ok_or_else(|| GateError::Verify("the ledger does not open".into()))?;
    let size = usize::try_from(size).map_err(|_| GateError::Verify("size".into()))?;
    if size == 0 || size > store.len() {
        return Err(GateError::Verify(
            "the ledger is shorter than the one verified before".into(),
        ));
    }
    match ledger_root(&store, size) {
        Some(r) if r == root_hex => Ok((format!("{line} extends={size}"), store)),
        _ => Err(GateError::Verify(
            "the ledger does not extend the one verified before".into(),
        )),
    }
}

/// [`work_events`] by writers of the built-in list; refused when one record is by a writer the owner named.
pub fn read_work(dir: &Path) -> Res<Vec<(Handle, WorkMeta)>> {
    let own = || GateError::Verify("a work record is by a writer the owner named".into());
    work_events(dir)?
        .into_iter()
        .map(|(w, meta)| Ok((Handle::parse(&w).ok_or_else(own)?, meta)))
        .collect()
}

/// Who wrote each work record, and its work block, in ledger order, after a full verification. The owner's records are left out.
pub fn work_events(dir: &Path) -> Res<Vec<(String, WorkMeta)>> {
    let (_, store) = open_verified_work(dir)?;
    let Some(store) = store else {
        return Ok(vec![]);
    };
    let undecodable = || GateError::Verify("undecodable".into());
    let mut out = Vec::new();
    for i in 0..store.len() {
        let rec = store.record(i).ok_or_else(undecodable)?;
        let (payload, _) = decode_record(&rec).map_err(|_| undecodable())?;
        let ev = decode_any(&payload).map_err(|_| undecodable())?;
        if let Some((writer, w)) = ev.work() {
            out.push((writer.to_string(), w.clone()));
        }
    }
    Ok(out)
}

/// A file as an export read it: its bytes and its permissions, both of one open file.
type ReadFile = (Vec<u8>, std::fs::Permissions);

/// Read `from` for an export; `None` when nothing at all has that name. A link to a file elsewhere is followed; only a regular
/// file is opened, and anything that is there but cannot be read is an error: an export that left it out would verify.
fn export_source(from: &Path, name: &str) -> Res<Option<ReadFile>> {
    use std::io::Read;
    if matches!(std::fs::symlink_metadata(from), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(None);
    }
    let read = || -> std::io::Result<ReadFile> {
        let mut file = entropa_core::key_read::open_regular(from)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok((bytes, file.metadata()?.permissions()))
    };
    read().map(Some).map_err(|_| {
        GateError::Io(format!(
            "cannot export: {name} cannot be read, or is not a regular file"
        ))
    })
}

/// The files of a ledger an export copies, in the order a writer appends to them.
const LOGS: [&str; 3] = ["records.log", "checkpoints.log", "witnesses.log"];
/// An export that meets a ledger in the middle of an append looks at it again, this long apart,
const EXPORT_WAIT: std::time::Duration = std::time::Duration::from_millis(10);
/// takes it as it is after this many looks in a row that found no file changed,
const EXPORT_IDLE_WAITS: u32 = 50;
/// and is refused when it still changes after this long.
const EXPORT_FOR: std::time::Duration = std::time::Duration::from_secs(5);

/// Each of [`LOGS`] in `from`, read again while a writer is appending: until no file changed during the read and the last
/// checkpoint counts every record. No lock is taken. A ledger that stays otherwise and no longer changes (a writer died, a file is
/// damaged) is returned as it is, nothing cut: verify says what is wrong with it. One that goes on changing is refused. A file that
/// cannot be read is an error at once, in every read.
fn read_logs(from: &Path) -> Res<[Option<ReadFile>; 3]> {
    let start = std::time::Instant::now();
    let (mut idle, mut before) = (0, None);
    loop {
        let mut logs = [None, None, None];
        for (log, name) in logs.iter_mut().zip(LOGS) {
            *log = export_source(&from.join(name), name)?;
        }
        let read = logs
            .each_ref()
            .map(|l| l.as_ref().map(|(b, _)| b.len() as u64));
        let now = LOGS.map(|name| std::fs::metadata(from.join(name)).ok().map(|m| m.len()));
        if read == now && covers_every_record(&logs) {
            return Ok(logs);
        }
        idle = if before == Some(read) && read == now {
            idle + 1
        } else {
            0
        };
        if idle == EXPORT_IDLE_WAITS {
            return Ok(logs);
        }
        if start.elapsed() >= EXPORT_FOR {
            return Err(GateError::Io(
                "cannot export: a writer is at work, try again".into(),
            ));
        }
        before = Some(read);
        std::thread::sleep(EXPORT_WAIT);
    }
}

/// Whether every line is whole and the last checkpoint counts as many records as there are. Only to see an append under way:
/// nothing here is checked as verify checks it.
fn covers_every_record(logs: &[Option<ReadFile>; 3]) -> bool {
    let [records, checkpoints, witnesses] = logs
        .each_ref()
        .map(|l| l.as_ref().map_or(&b""[..], |(b, _)| b));
    let whole = |b: &[u8]| b.is_empty() || b.ends_with(b"\n");
    let counted = match checkpoints.split(|b| *b == b'\n').rfind(|l| !l.is_empty()) {
        None => Some(0),
        Some(line) => serde_json::from_slice::<Value>(line)
            .ok()
            .and_then(|c| c["size"].as_u64()),
    };
    let held = records.iter().filter(|b| **b == b'\n').count() as u64;
    [records, checkpoints, witnesses].into_iter().all(whole) && counted == Some(held)
}

/// Copy what a verifier needs (both ledgers and the public files) to `out`; never a private key. What is not there yet is left out;
/// anything that is there but cannot be read is an error. Everything is read before anything is written, and a file is replaced
/// whole, so a link at its name is not written through and a file copied onto itself keeps its content. Each ledger is copied as
/// it is between two appends, also while a writer appends (see `read_logs`). A cut last
/// line is copied as it is, and said on standard error.
pub fn export_work(dir: &Path, out: &Path) -> Res<()> {
    let fail = || GateError::Io("cannot write the export".into());
    // before anything is written: a link where a directory goes would put the files somewhere else
    for sub in [WORK, APPROVALS] {
        if std::fs::symlink_metadata(out.join(sub)).is_ok_and(|m| !m.is_dir()) {
            return Err(GateError::Io(format!(
                "cannot write the export: {sub} in the output directory is a link or a file"
            )));
        }
    }
    let mut files: Vec<(PathBuf, &str, ReadFile)> = Vec::new();
    for f in ["node.pub", "work-trust.json", "approvals-directory.json"] {
        let read = export_source(&dir.join(f), f)?;
        files.extend(read.map(|r| (out.to_path_buf(), f, r)));
    }
    let mut folders = Vec::new();
    let mut notes = Vec::new();
    for sub in [WORK, APPROVALS] {
        let from = dir.join(sub);
        if !FileStore::is_there(&from).map_err(|e| {
            let why = match e {
                LedgerError::Io(why) => why,
                _ => "it does not open".into(),
            };
            GateError::Io(format!("cannot export the {sub} ledger: {why}"))
        })? {
            continue;
        }
        let to = out.join(sub);
        let logs = read_logs(&from)?;
        both_or_none(sub, &logs)?;
        for (log, f) in logs.iter().zip(LOGS) {
            if log
                .as_ref()
                .is_some_and(|(b, _)| b.last().is_some_and(|c| *c != b'\n'))
            {
                notes.push(format!(
                    "the last line is cut in {f} of the {sub} ledger: copied as it is, and verify will refuse the copy"
                ));
            }
        }
        for (log, f) in logs.into_iter().zip(LOGS) {
            files.extend(log.map(|r| (to.clone(), f, r)));
        }
        folders.push(to);
    }
    std::fs::create_dir_all(out).map_err(|_| fail())?;
    for d in &folders {
        std::fs::create_dir_all(d).map_err(|_| fail())?;
    }
    for (to, name, (bytes, permissions)) in files {
        entropa_ledger::durable::replace_durably(&to, name, &bytes)
            .and_then(|()| std::fs::set_permissions(to.join(name), permissions))
            .map_err(|_| fail())?;
    }
    for note in notes {
        eprintln!("{note}");
    }
    Ok(())
}

/// A ledger has both of its files or has not begun: one with lines in one and without the other verifies in no copy.
fn both_or_none(sub: &str, logs: &[Option<ReadFile>]) -> Res<()> {
    let holds = |i: usize| logs[i].as_ref().is_some_and(|(bytes, _)| !bytes.is_empty());
    let (gone, more) = match (&logs[0], &logs[1]) {
        (None, _) if holds(1) => (LOGS[0], ""),
        (_, None) if holds(0) => (
            LOGS[1],
            "; when a stop at the ledger's very first record left it so, the next record puts that right",
        ),
        _ => return Ok(()),
    };
    Err(GateError::Io(format!(
        "cannot export the {sub} ledger: its {gone} is missing{more}"
    )))
}

pub(crate) fn role_str(r: Role) -> &'static str {
    match r {
        Role::Human => "human",
        Role::Ai => "ai",
        Role::Service => "service",
    }
}
fn role_parse(s: &str) -> Option<Role> {
    match s {
        "human" => Some(Role::Human),
        "ai" => Some(Role::Ai),
        "service" => Some(Role::Service),
        _ => None,
    }
}

/// Set the approvals directory (who may request, approve or attest). The previous one is kept as `approvals-directory.json.prev-N`.
pub fn set_directory(dir: &Path, directory: &Directory) -> Res<()> {
    replace_file(
        dir,
        "approvals-directory.json",
        directory_text(directory).as_bytes(),
    )
}
/// The text of the directory file.
fn directory_text(directory: &Directory) -> String {
    let actors: Vec<Value> = directory
        .actors
        .iter()
        .map(|(id, a)| {
            json!({"key_id": id, "pubkey": a.pubkey_hex, "role": role_str(a.role),
                "may_approve": a.may_approve.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
                "may_attest_for": a.may_attest_for, "revoked_at": a.revoked_at})
        })
        .collect();
    json!({ "actors": actors }).to_string()
}
/// Set the approvals directory from a file in the format [`set_directory`] writes; the file is read and checked first.
/// Returns the warnings to show, one line each: "stored" does not mean that every key named as revoked is, or stays, revoked.
pub fn set_directory_file(dir: &Path, file: &Path) -> Res<Vec<String>> {
    let text = crate::input::text(file, "the directory file").map_err(GateError::Io)?;
    let new = parse_directory(&text)
        .map_err(|e| GateError::Invalid(format!("the directory file is not valid: {e}")))?;
    // read before it is replaced
    let old = directory_is_set(dir).then(|| load_directory(dir));
    set_directory(dir, &new)?;
    let mut warnings = Vec::new();
    let old = match old {
        Some(Ok(d)) => d,
        Some(Err(why)) => {
            warnings.push(format!("the directory stored before does not load ({why}): its revocations could not be compared with the new ones"));
            Directory::new()
        }
        None => Directory::new(),
    };
    warnings.extend(revocation_warnings(dir, &old, &new));
    Ok(warnings)
}

/// One line for each key whose revocation is not in force yet, or was in the old directory and is dropped, raised or left out.
fn revocation_warnings(dir: &Path, old: &Directory, new: &Directory) -> Vec<String> {
    let mut out = Vec::new();
    if [old, new]
        .iter()
        .all(|d| d.actors.values().all(|a| a.revoked_at.is_none()))
    {
        return out;
    }
    let len = match approvals_log(dir, None) {
        Ok((log, _)) => Some(log.len()),
        Err(e) => {
            out.push(format!("the approvals log cannot be read ({e}): whether each revocation is in force is not known"));
            None
        }
    };
    // an index equal to the length refuses the very next event; with no log to compare, nothing is said to be ahead of it
    let ahead = |at: usize| len.is_some_and(|len| at > len);
    // the id of a human without a key is only text from the file: escaped, so that it cannot break the line
    for (id, a) in &old.actors {
        let gone = !new.actors.contains_key(id);
        if let Some(was) = a.revoked_at.filter(|_| gone) {
            let id = id.escape_debug();
            out.push(format!("key {id}: it was revoked from index {was} and is now gone from the directory: nothing it signs is accepted, but the revocation is forgotten, so if the key is added again it is active"));
        }
    }
    for (id, a) in &new.actors {
        let was = old.actors.get(id).and_then(|a| a.revoked_at);
        let id = id.escape_debug();
        let again = |was: usize| {
            if ahead(was) {
                "this key is STILL ACTIVE"
            } else {
                "this key is ACTIVE AGAIN"
            }
        };
        match (was, a.revoked_at) {
            (Some(was), None) => out.push(format!(
                "key {id}: it was revoked from index {was} and now has no revocation: {}",
                again(was)
            )),
            (was, Some(at)) if ahead(at) => {
                let len = len.unwrap_or(0);
                let raised = was
                    .filter(|was| *was < at)
                    .map(|was| format!(" (it was revoked from index {was}: {})", again(was)))
                    .unwrap_or_default();
                out.push(format!("key {id}: revoked_at {at} is a log index, not a time, and the approvals log holds {len} events: this key is STILL ACTIVE{raised}"));
            }
            (Some(was), Some(at)) if was < at => out.push(format!("key {id}: it was revoked from index {was} and now has revoked_at {at}: its events from index {was} to just before {at} count again")),
            _ => {}
        }
    }
    out
}

fn directory_is_set(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir.join("approvals-directory.json")).is_ok()
}

/// The directory in force, or why there is none, as a fixed sentence.
fn load_directory(dir: &Path) -> Result<Directory, &'static str> {
    const FILE: &str = "approvals-directory.json";
    if !directory_is_set(dir) {
        return Err("no approvals directory is set");
    }
    let text = read_trusted(dir, FILE)
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or("the file cannot be read, is too large, is a link, or others may write it")?;
    parse_directory(&text)
}

/// Why approvals have no directory to go by (none set, or one that is not taken); `None` when there is one.
pub fn directory_problem(dir: &Path) -> Option<&'static str> {
    load_directory(dir).err()
}

/// The whole directory or nothing: a field that is not known, repeated or of another kind, a key named twice, or a key id that
/// is not the key's refuses it, so a revocation written wrongly is never read as an active key. The error is a fixed sentence.
fn parse_directory(text: &str) -> Result<Directory, &'static str> {
    const FIELDS: [&str; 6] = [
        "key_id",
        "pubkey",
        "role",
        "may_approve",
        "may_attest_for",
        "revoked_at",
    ];
    // ML-DSA-65, the one signature kind of approval events
    const PUBKEY_BYTES: usize = 1952;
    const ACTORS: &str = "actors is not a list of entries";
    let v = entropa_witness::strict_json::from_str(text)
        .map_err(|_| "not JSON, or a field is repeated")?;
    if v.as_object().ok_or(ACTORS)?.keys().any(|k| k != "actors") {
        return Err("an unknown field beside actors");
    }
    let mut d = Directory::new();
    for a in v["actors"].as_array().ok_or(ACTORS)? {
        let known = |k: &String| FIELDS.contains(&k.as_str());
        if !a.as_object().ok_or(ACTORS)?.keys().all(known) {
            return Err("an unknown field in an entry");
        }
        let actor = Actor {
            pubkey_hex: a["pubkey"]
                .as_str()
                .ok_or("a pubkey is not text")?
                .to_string(),
            role: a["role"]
                .as_str()
                .and_then(role_parse)
                .ok_or("a role is not human, ai or service")?,
            may_approve: a["may_approve"]
                .as_array()
                .and_then(|l| {
                    l.iter()
                        .map(|c| c.as_str().and_then(ActionClass::parse))
                        .collect::<Option<Vec<_>>>()
                })
                .ok_or("a may_approve is not a list of known action classes")?,
            may_attest_for: a["may_attest_for"]
                .as_array()
                .and_then(|l| {
                    l.iter()
                        .map(|c| c.as_str().map(String::from))
                        .collect::<Option<Vec<_>>>()
                })
                .ok_or("a may_attest_for is not a list of key ids")?,
            revoked_at: match &a["revoked_at"] {
                Value::Null => None,
                n => Some(
                    n.as_u64()
                        .and_then(|n| usize::try_from(n).ok())
                        .ok_or("a revoked_at is not null or a plain whole number")?,
                ),
            },
        };
        let id = a["key_id"].as_str().ok_or("a key_id is not text")?;
        let key_len = hex::decode(&actor.pubkey_hex).map(|k| k.len());
        if !matches!(key_len, Ok(0 | PUBKEY_BYTES)) {
            return Err("a pubkey is neither empty nor a public key in hex");
        }
        // a human without a key has an id made from a name, which is not in the file
        if !actor.pubkey_hex.is_empty() && entropa_approvals::key_id(&actor.pubkey_hex) != id {
            return Err("a key_id is not the one of its pubkey");
        }
        if d.actors.insert(id.to_string(), actor).is_some() {
            return Err("a key is listed twice");
        }
    }
    Ok(d)
}

/// The approvals ledger as an in-memory log (records as stored) with the event in each record, after its checkpoints are checked under
/// the node key. A record that is no approval event is refused by its number: a replay passes over it, but the files of another ledger,
/// which the same key signed, may lie there. Beside a writer it is looked at again until its last checkpoint covers every record. The
/// whole ledger or a refusal: it is never answered from its sealed part ([`FileStore::sealed_part`]), since a denial or a revocation that
/// is being written must not be left out.
fn approvals_log(dir: &Path, now: Option<u64>) -> Res<(TransparencyLog, Vec<SignedEvent>)> {
    let at = dir.join(APPROVALS);
    let Some(store) = entropa_nodecore::open_whole(&at).map_err(|e| {
        GateError::Verify(match e {
            entropa_nodecore::NodeError::Verify(m) => {
                format!(
                    "the approvals ledger: {m}; if nobody was repairing it, a person has to look (docs/RUNBOOK-APPROVALS.md)"
                )
            }
            _ => format!("{APPROVALS_MALFORMED}{}", left_there(dir, now)),
        })
    })?
    else {
        return Ok((TransparencyLog::new(), Vec::new()));
    };
    let (log, events) = approvals_in(&store, &node_pub(dir)?)?;
    if approvals_covered(&store) != store.len() {
        return Err(GateError::Verify(format!(
            "{APPROVALS_NOT_COVERED}{}",
            left_there(dir, now)
        )));
    }
    Ok((log, events))
}

const APPROVALS_MALFORMED: &str =
    "the approvals ledger does not match its checkpoints or is malformed";
const APPROVALS_NOT_COVERED: &str = "the last approvals checkpoint does not cover every record";

/// The end of the message about an approvals ledger that is not read: who puts it right.
fn left_there(dir: &Path, now: Option<u64>) -> &'static str {
    let by_the_next = Found::at(&dir.join(APPROVALS)).is_ok_and(|f| {
        let looked = node_pub(dir).and_then(|key| {
            let events = approvals_in(&f.ledger, &key)?.1;
            // without a clock the newest event's own time stands for it, and the answer says so
            let newest = || events.iter().map(|e| e.event.ts).max().unwrap_or(0);
            approvals_found(dir, &f.ledger, &key, now.unwrap_or_else(newest))
        });
        looked.is_ok_and(|a| a.waiting.is_some() || f.cut_checkpoint)
    });
    match (by_the_next, now) {
        (true, Some(_)) => {
            ": its last event has no whole checkpoint. When no writer is at work, a stop left it so, and the next `work approve` puts \
             that right (docs/RUNBOOK-APPROVALS.md)"
        }
        (true, None) => {
            ": its last event has no whole checkpoint. When no writer is at work, a stop left it so, and the next `work approve` puts \
             that right, unless this node's clock is behind the time of an event there (docs/RUNBOOK-APPROVALS.md)"
        }
        _ => ": a person has to look (docs/RUNBOOK-APPROVALS.md)",
    }
}

/// How many records of the approvals ledger its last checkpoint covers.
fn approvals_covered(store: &dyn LedgerStore) -> usize {
    store.checkpoints().last().map_or(0, |c| c.size)
}

/// The approvals ledger as a writer finds it.
struct FoundApprovals {
    log: TransparencyLog,
    events: Vec<SignedEvent>,
    /// Its last event, when a stop left it without its checkpoint: one that checks, so the writer finishes it or sets it aside.
    waiting: Option<Waiting>,
}
#[derive(Clone, Copy)]
struct Waiting {
    kind: &'static str,
    version: u8,
    /// Whether it gets its checkpoint: a deny and a consume only take permission away. A request or an approve never counted, and its
    /// sender, who was not answered, sends it again.
    finish: bool,
}

/// Reads the approvals ledger for a writer, under the directory in force. An error for whatever a person has to look at: more than one
/// record after the last checkpoint, or one there that would not be recorded today.
fn approvals_found(
    dir: &Path,
    store: &dyn LedgerStore,
    pubkey: &str,
    now: u64,
) -> Res<FoundApprovals> {
    let person = |why: &str| {
        GateError::Verify(format!(
            "{APPROVALS_NOT_COVERED}: {why}, so nothing was changed and nothing was recorded (docs/RUNBOOK-APPROVALS.md)"
        ))
    };
    let (log, events) = approvals_in(store, pubkey)?;
    let waiting = match store.len() - approvals_covered(store) {
        0 => None,
        1 => {
            let (e, before) = events
                .split_last()
                .ok_or_else(|| person("the record is missing"))?;
            let directory =
                load_directory(dir).map_err(|_| person("there is no approvals directory"))?;
            for_this_node(e, pubkey)
                .and_then(|()| attested_class(e, before))
                .and_then(|()| replayed(&log, before.len(), &directory, now))
                .map_err(|code| person(&format!("the record after it does not check ({code})")))?;
            Some(Waiting {
                kind: approval_kind(&e.event.body),
                version: e.event.version,
                finish: matches!(e.event.body, Body::Deny { .. } | Body::Consume),
            })
        }
        n => return Err(person(&format!("{n} records stand after it"))),
    };
    Ok(FoundApprovals {
        log,
        events,
        waiting,
    })
}

/// Every record of the approvals ledger, after the signature of every checkpoint is checked.
fn approvals_in(store: &dyn LedgerStore, pubkey: &str) -> Res<(TransparencyLog, Vec<SignedEvent>)> {
    let (mut log, mut events) = (TransparencyLog::new(), Vec::new());
    for cp in store.any_checkpoints() {
        let ok = match &cp {
            entropa_core::anchor::AnyCheckpoint::V1(c) => c.verify_signature(pubkey),
            entropa_core::anchor::AnyCheckpoint::V2(c) => c.verify_signature(pubkey),
            entropa_core::anchor::AnyCheckpoint::V3(c) => c.verify_signature(pubkey),
        };
        if !ok {
            return Err(GateError::Verify(
                "an approvals checkpoint does not verify".into(),
            ));
        }
    }
    for i in 0..store.len() {
        let record = store
            .record(i)
            .ok_or_else(|| GateError::Verify("record missing".into()))?;
        let read = decode_record(&record).ok();
        if let Some(Err(entropa_approvals::ApprovalError::Invalid(m))) =
            read.as_ref().map(|(p, _)| decode_approval(p))
        {
            if m == entropa_approvals::NEWER_VERSION {
                return Err(GateError::Verify(format!(
                    "the approvals ledger: record {i} is an approval event of a newer version than this program knows, so the ledger is \
                     not used and nothing was recorded: update the program (docs/RUNBOOK-APPROVALS.md)"
                )));
            }
        }
        let event = read
            .and_then(|(p, label)| Some((decode_approval(&p).ok()?, label?)))
            .filter(|(e, label)| *label == format!("approval.{}", approval_kind(&e.event.body)))
            .ok_or_else(|| {
                GateError::Verify(format!(
                    "the approvals ledger: record {i} is not an approval event, so the ledger is not used and nothing was recorded \
                     (docs/RUNBOOK-FAILURES.md, \"Another ledger's files in the folder\")"
                ))
            })?;
        events.push(event.0);
        log.append(&record);
    }
    Ok((log, events))
}
/// The kind of an approval event, as it stands in the label of its record.
fn approval_kind(body: &Body) -> &'static str {
    match body {
        Body::Request { .. } => "request",
        Body::Approve { .. } => "approve",
        Body::Deny { .. } => "deny",
        Body::Consume => "consume",
    }
}

pub(crate) fn reject_code(r: RejectReason) -> &'static str {
    match r {
        RejectReason::Malformed => "bad_event",
        RejectReason::UnknownActor => "unknown_actor",
        RejectReason::RevokedKey => "revoked",
        RejectReason::BadSignature => "bad_signature",
        RejectReason::NotAllowedApprover => "not_allowed_approver",
        RejectReason::SelfApproval => "self_approval",
        RejectReason::NoSuchRequest => "no_such_request",
        RejectReason::Expired => "expired",
        RejectReason::Superseded => "superseded",
        RejectReason::FutureTimestamp => "clock_ahead",
        RejectReason::AttestationNotPermitted => "attestation_not_permitted",
        RejectReason::BadConsume => "bad_consume",
        RejectReason::OlderVersion => "older_version",
    }
}

/// The id of this node as an approval request must name it ([`entropa_approvals::node_id`] of the node's public
/// key).
pub fn node_id(dir: &Path) -> Res<String> {
    Ok(entropa_approvals::node_id(&load(dir)?.pubkey_hex()))
}

/// Record one signed approval event (request, approve, deny, consume), checked first: the event is version 3, or a denial or use of version 2
/// before the first event of version 3 is recorded, and a request names this node ([`node_id`]), otherwise `unsupported_version`,
/// `older_version` or `wrong_node`; it replays without rejection after the
/// events already recorded, under the current directory; and an approval or denial on a keyless human's word is for a
/// class in [`ATTESTED_CLASSES`]; an approval or a use is not for a request that is `unsettled` ([`State::unsettled_by`]): undo the change of
/// the directory, or ask again; a decision or consume dated more than [`entropa_approvals::MAX_SKEW_SECS`] before `now`
/// is `time_too_old`, and one dated more than that before the newest recorded event or `now`, whichever is earlier, is
/// `time_before_log` (an event dated ahead of the clock by one signer never raises the bar for the others). A ledger that
/// cannot be written gives `Io`: approvals are not queued. The event is judged under the hold of the writer lock it is written under.
/// What a stop left is put right before that, and said on standard error.
///
/// Whoever acts on an approval records its use first and acts only when it is recorded: a refused use means no action.
pub fn record_approval(dir: &Path, signed_event: &str, now: u64) -> Result<u64, WorkError> {
    node_dir_private(dir)?;
    const BAD: WorkError = WorkError::Refused("bad_event");
    if signed_event.len() > MAX_WORK_REQUEST {
        return Err(BAD);
    }
    let e = decode_approval(signed_event.trim()).map_err(|_| BAD)?;
    taken_version(&e.event).map_err(WorkError::Refused)?;
    let probe = load(dir).map_err(|e| WorkError::Io(e.to_string()))?;
    for_this_node(&e, &probe.pubkey_hex()).map_err(WorkError::Refused)?;
    let directory = load_directory(dir).map_err(|_| WorkError::Refused("not_configured"))?;
    // an event that would not be the first of a ledger starts none
    if !FileStore::is_there(&dir.join(APPROVALS)).map_err(|_| approvals_malformed())? {
        judged(&e, TransparencyLog::new(), &[], &directory, now)?;
    }
    let (mut store, log, events) = open_approvals(dir, &probe, now)?;
    // read again under the hold of the lock: a change made since is in force
    let directory = load_directory(dir).map_err(|_| WorkError::Refused("not_configured"))?;
    let record = judged(&e, log, &events, &directory, now)?;
    let r = append_record_v2_to(&mut store, &probe, &record, now).map_err(approvals_unwritten)?;
    Ok(r.index)
}

fn approvals_malformed() -> WorkError {
    WorkError::Io(GateError::Verify(APPROVALS_MALFORMED.into()).to_string())
}

/// Approvals have no outbox: a store that cannot be written is a plain error and nothing is recorded (never `Queued`).
fn approvals_unwritten(e: NodeError) -> WorkError {
    match e {
        NodeError::Store(StoreStage::Open | StoreStage::Append, _) => {
            WorkError::Io("the approvals ledger could not be written; nothing was recorded".into())
        }
        other => WorkError::Io(other.to_string()),
    }
}

/// Opens the approvals ledger for writing, with every event in it. A stop leaves at most one event without its checkpoint, or a last
/// line cut short. All of the ledger is looked at first: a cut record line, and whatever does not check, ends it here with every file
/// as it was, for a person to look at. Then a cut checkpoint line, which is this node's own, is moved aside; a waiting deny or consume
/// gets the checkpoint it lacks, however long it waited; and a waiting request or approve is set aside (see [`Waiting`]). No checkpoint
/// is signed over a record that is no approval event: another ledger's files may have been put here.
fn open_approvals(
    dir: &Path,
    probe: &Probe,
    now: u64,
) -> Result<(FileStore, TransparencyLog, Vec<SignedEvent>), WorkError> {
    use std::io::Write;
    let mut found = None;
    let opened =
        FileStore::open_to_append_after(&dir.join(APPROVALS), &probe.pubkey_hex(), |there| {
            let looked = approvals_found(dir, &there.ledger, &probe.pubkey_hex(), now);
            let ok = looked.is_ok();
            found = Some(looked);
            ok.then_some(())
                .ok_or_else(|| LedgerError::Verify(String::new()))
        });
    let found = found
        .transpose()
        .map_err(|e| WorkError::Io(e.to_string()))?;
    let mut store = opened.map_err(|e| match e {
        LedgerError::Io(m) => approvals_unwritten(NodeError::Store(StoreStage::Open, m)),
        LedgerError::Verify(m) => WorkError::Io(NodeError::Verify(m).to_string()),
        _ => WorkError::Io(
            GateError::Verify(format!(
                "{APPROVALS_MALFORMED}{}",
                left_there(dir, Some(now))
            ))
            .to_string(),
        ),
    })?;
    let found = found.ok_or_else(approvals_malformed)?;
    let say = |line: &str| {
        let _ = writeln!(std::io::stderr(), "ledger: {line}");
    };
    store.repairs().iter().for_each(|l| say(l));
    let Some(w) = found.waiting else {
        return Ok((store, found.log, found.events));
    };
    let a = if w.kind == "approve" { "an" } else { "a" };
    let left = format!("{a} {} that a stop left without its checkpoint is", w.kind);
    if w.finish {
        finish_uncovered(&mut store, probe, now).map_err(approvals_unwritten)?;
        say(&format!("{left} finished: it counts"));
        return Ok((store, found.log, found.events));
    }
    let covered = approvals_covered(&store);
    let aside = store
        .set_aside_records_after(covered)
        .map_err(|e| approvals_unwritten(NodeError::Store(StoreStage::Append, format!("{e:?}"))))?;
    let then = if w.version < 3 {
        "ask again as version 3"
    } else {
        "it must be sent again"
    };
    say(&format!(
        "{left} set aside, so {then}: {}",
        aside.unwrap_or_default()
    ));
    let (log, events) =
        approvals_in(&store, &probe.pubkey_hex()).map_err(|e| WorkError::Io(e.to_string()))?;
    Ok((store, log, events))
}

/// A node takes events of version 3. Of version 2 it takes a denial and a use, which only take permission away; the replay ends that with the
/// first event of version 3 (`older_version`).
fn taken_version(e: &entropa_approvals::Event) -> Result<(), &'static str> {
    match (e.version, &e.body) {
        (3, _) | (2, Body::Deny { .. } | Body::Consume) => Ok(()),
        _ => Err("unsupported_version"),
    }
}

/// An event of a ledger of approvals names its node from version 2 on, and only requests that name this node are for it: an approval is for
/// one node.
fn for_this_node(e: &SignedEvent, pubkey: &str) -> Result<(), &'static str> {
    if !matches!(e.event.version, 2 | 3) {
        return Err("unsupported_version");
    }
    match &e.event.body {
        Body::Request { node, .. }
            if node.as_deref() != Some(entropa_approvals::node_id(pubkey).as_str()) =>
        {
            Err("wrong_node")
        }
        _ => Ok(()),
    }
}

/// The record of `e` as the next one after `events`, which are those of `log`, when it is to be recorded at `now`.
fn judged(
    e: &SignedEvent,
    mut log: TransparencyLog,
    events: &[SignedEvent],
    directory: &Directory,
    now: u64,
) -> Result<Vec<u8>, WorkError> {
    // before any other judgement of a time, as each of them would name another reason. A denial only takes away, so it is taken when this clock
    // can count it
    let before = replay(&log, directory, now);
    let ahead = e.event.ts > now.saturating_add(entropa_approvals::MAX_SKEW_SECS);
    if ahead || !matches!(e.event.body, Body::Deny { .. }) {
        clock_right(&before).map_err(|e| WorkError::Io(e.to_string()))?;
    }
    // a decision or consume is dated by its signer; it is recorded only when that time is not more than the clock skew
    // behind this node's clock, nor behind the newest event already recorded or this node's clock, whichever is earlier
    // (replay bounds the time only from above; an event dated up to the skew ahead must not lift the bar above the clock's)
    if !matches!(e.event.body, Body::Request { .. }) {
        // when both bounds are broken the log bound is named: it holds even when this node's clock is set back
        let floor = |t: u64| t.saturating_sub(entropa_approvals::MAX_SKEW_SECS);
        let newest = events.iter().map(|s| s.event.ts).max();
        if newest.is_some_and(|t| e.event.ts < floor(t.min(now))) {
            return Err(WorkError::Refused("time_before_log"));
        }
        if e.event.ts < floor(now) {
            return Err(WorkError::Refused("time_too_old"));
        }
    }
    attested_class(e, events).map_err(WorkError::Refused)?;
    // whether the approval a use is of rests on a revoked key: it opens nothing, so its use is not taken either
    let revoked = matches!(e.event.body, Body::Consume)
        && check_request(
            &before,
            &e.event.request_id,
            now,
            &AttestationPolicy {
                accepted_for: Vec::new(),
            },
        ) == GateDecision::Blocked(BlockReason::ApproverRevoked);
    let index = append_event(&mut log, e).map_err(|_| WorkError::Refused("bad_event"))?;
    let state = replay(&log, directory, now);
    // unsettled before this event; a denial only takes away, so it is taken there too
    if matches!(e.event.body, Body::Approve { .. } | Body::Consume)
        && state
            .unsettled_by(&e.event.request_id)
            .is_some_and(|r| r.index != index)
    {
        return Err(WorkError::Refused("unsettled"));
    }
    taken(&state, index).map_err(WorkError::Refused)?;
    if revoked {
        return Err(WorkError::Refused("approver_revoked"));
    }
    Ok(log
        .record(index)
        .ok_or_else(|| WorkError::Io("the record was not built".into()))?
        .to_vec())
}

/// Whether the replay of `log` takes the event at `index`.
fn replayed(
    log: &TransparencyLog,
    index: usize,
    directory: &Directory,
    now: u64,
) -> Result<(), &'static str> {
    taken(&replay(log, directory, now), index)
}
fn taken(state: &State, index: usize) -> Result<(), &'static str> {
    match state.rejected.iter().find(|r| r.index == index) {
        Some(r) => Err(reject_code(r.reason)),
        None => Ok(()),
    }
}

/// An approval or denial on a keyless human's word is for a request of `events` whose class is in [`ATTESTED_CLASSES`].
fn attested_class(e: &SignedEvent, events: &[SignedEvent]) -> Result<(), &'static str> {
    let attested = matches!(
        &e.event.body,
        Body::Approve {
            on_behalf_of: Some(_),
            ..
        } | Body::Deny {
            on_behalf_of: Some(_),
            ..
        }
    );
    if attested {
        let class = events.iter().find_map(|s| match s.event.body {
            Body::Request { action_class, .. } if s.event.request_id == e.event.request_id => {
                Some(action_class)
            }
            _ => None,
        });
        if !class.is_some_and(|c| ATTESTED_CLASSES.contains(&c)) {
            return Err("attestation_not_permitted");
        }
    }
    Ok(())
}

/// The terms the ledger holds for the request that the recorded event at `index` names or answers, for a person: a line of `name=value`, a line in
/// plain words (who asked, for which node, how long and until when), and, for a request of version 1 or 2, one that says that the approver's
/// signature does not cover the lifetime and the short label. So a caller shows all of it.
pub fn approval_terms(dir: &Path, index: u64) -> Res<String> {
    let events = read_approvals(dir)?;
    // only the asker's role is taken from it
    let directory = load_directory(dir).unwrap_or_default();
    let missing = || GateError::Invalid("no such request".into());
    let id = &usize::try_from(index)
        .ok()
        .and_then(|i| events.get(i))
        .ok_or_else(missing)?
        .event
        .request_id;
    events
        .iter()
        .find_map(|s| match &s.event.body {
            Body::Request {
                action_class,
                subject_hash,
                subject_ref,
                valid_for_secs,
                node,
            } if &s.event.request_id == id => Some(format!(
                "request={id} class={} subject={subject_hash} ref={subject_ref} valid_for_secs={valid_for_secs} expires={}\n{}",
                action_class.as_str(),
                s.event.ts.saturating_add(*valid_for_secs),
                crate::shown::in_plain_words(&directory, &s.event, *valid_for_secs, node.as_deref())
            )),
            _ => None,
        })
        .ok_or_else(missing)
}

/// Replay the approvals ledger under the current directory. Refused when a record in it is no approval event. Beside a writer this can take
/// some seconds: read the clock again before the answer is asked about a time ([`entropa_approvals::check`]).
pub fn approvals_state(dir: &Path, now: u64) -> Res<State> {
    Ok(approvals_seen(dir, now)?.state)
}

/// The approvals ledger as it was found whole.
pub(crate) struct Seen {
    pub(crate) events: Vec<SignedEvent>,
    /// The directory in force then.
    pub(crate) directory: Directory,
    /// What the one makes of the other at `now`.
    pub(crate) state: State,
    /// The time at which it was found so.
    pub(crate) now: u64,
}

/// Reads the approvals ledger at `now`, or at the later moment at which it was found whole ([`approvals_log`]). The directory is the one of
/// that moment too: who was revoked meanwhile opens nothing.
pub(crate) fn approvals_seen(dir: &Path, now: u64) -> Res<Seen> {
    let started = std::time::Instant::now();
    let directory = || {
        load_directory(dir).map_err(|e| GateError::Invalid(format!("no approvals directory: {e}")))
    };
    directory()?;
    let (log, events) = approvals_log(dir, Some(now))?;
    let directory = directory()?;
    let now = now.saturating_add(started.elapsed().as_secs());
    let state = replay(&log, &directory, now);
    clock_right(&state)?;
    Ok(Seen {
        events,
        directory,
        state,
        now,
    })
}

/// This node judged the time of every event before it recorded it, so one that is dated ahead now says that the node's clock was set back since.
/// By such a clock an approval that ran out unused would be open again, and a recorded use or denial would not count yet. So nothing is
/// read as open and only a denial is taken, until the clock is right. The one place for it: every read of the state ([`approvals_seen`]) and
/// the door ([`judged`]) ask here.
fn clock_right(state: &State) -> Res<()> {
    match state.dated_ahead() {
        None => Ok(()),
        Some((index, ts)) => Err(GateError::Verify(format!(
            "this node's clock is behind its approvals ledger (record {index} is dated {}): set the clock. Until it is right nothing is open \
             and only a denial is taken (docs/RUNBOOK-APPROVALS.md)",
            crate::shown::date(ts)
        ))),
    }
}

/// The recorded approval events, in ledger order, after the approvals ledger's checkpoints are checked.
pub fn read_approvals(dir: &Path) -> Res<Vec<SignedEvent>> {
    Ok(approvals_log(dir, None)?.1)
}

// Unix only: owner and permission bits
#[cfg(all(test, unix))]
mod read_owned_file_tests {
    #![allow(clippy::unwrap_used)]
    use super::read_owned_file;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU32, Ordering};

    static SEQ: AtomicU32 = AtomicU32::new(0);

    /// A node-like directory (owner-only) holding `f`, a plain owner-only file that reads "checked".
    #[cfg(unix)]
    fn setup(tag: &str) -> (PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let k = SEQ.fetch_add(1, Ordering::SeqCst);
        let d =
            std::env::temp_dir().join(format!("gate-read-owned-{tag}-{}-{k}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        let f = d.join("f");
        put(&f, b"checked", 0o600);
        (d, f)
    }
    #[cfg(unix)]
    fn put(p: &Path, b: &[u8], mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(p, b).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    /// Put `new` in the place of `f` (rename over it, as another writer would).
    #[cfg(unix)]
    fn swap(d: &Path, f: &Path, make: impl FnOnce(&Path)) {
        let new = d.join("new");
        make(&new);
        std::fs::rename(&new, f).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn ro1_a_file_put_in_place_after_the_check_is_not_the_one_read() {
        let (d, f) = setup("ro1");
        let got = read_owned_file(&d, &f, Some(64), || {
            swap(&d, &f, |n| put(n, b"swapped", 0o600));
        });
        assert_eq!(got.unwrap(), b"checked");
    }

    #[cfg(unix)]
    #[test]
    fn ro2_a_link_put_in_place_after_the_check_is_not_followed() {
        let (d, f) = setup("ro2");
        let open = d.join("anyone-writes");
        put(&open, b"anyone", 0o666);
        let got = read_owned_file(&d, &f, Some(64), || {
            swap(&d, &f, |n| std::os::unix::fs::symlink(&open, n).unwrap());
        });
        assert_eq!(got.unwrap(), b"checked");
    }

    #[cfg(unix)]
    #[test]
    fn ro3_an_oversized_file_put_in_place_after_the_check_is_not_read() {
        let (d, f) = setup("ro3");
        let got = read_owned_file(&d, &f, Some(64), || {
            swap(&d, &f, |n| put(n, &[b'x'; 65], 0o600));
        });
        assert_eq!(got.unwrap(), b"checked");
    }

    #[cfg(unix)]
    #[test]
    fn ro4_a_link_or_a_file_others_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let (d, f) = setup("ro4");
        let link = d.join("link");
        std::os::unix::fs::symlink(&f, &link).unwrap();
        assert!(read_owned_file(&d, &link, None, || {}).is_err());
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o620)).unwrap();
        assert!(read_owned_file(&d, &f, None, || {}).is_err());
    }
}

// only Unix trusts an outbox (owner check); elsewhere queue() refuses, pinned in outbox_off_unix_tests
#[cfg(all(test, unix))]
mod outbox_hook_tests {
    use super::*;

    #[test]
    fn the_hook_runs_once_inside_queue() {
        let t = tempfile::tempdir().unwrap();
        let ran = std::rc::Rc::new(std::cell::Cell::new(0));
        let r = ran.clone();
        outbox_hook::set(Some(Box::new(move || r.set(r.get() + 1))));
        queue(t.path(), &serde_json::json!({"x": 1})).unwrap();
        queue(t.path(), &serde_json::json!({"x": 2})).unwrap();
        assert_eq!(ran.get(), 1);
    }

    #[test]
    fn ob0_events_queued_at_the_same_time_in_a_node_without_an_outbox_are_all_kept() {
        let mut lost = 0;
        for _ in 0..200 {
            let t = tempfile::tempdir().unwrap();
            let start = std::sync::Barrier::new(4);
            let kept = std::thread::scope(|s| {
                let all: Vec<_> = (0..4)
                    .map(|i| {
                        let (start, dir) = (&start, t.path());
                        s.spawn(move || {
                            start.wait();
                            queue(dir, &serde_json::json!({ "x": i })).is_ok()
                        })
                    })
                    .collect();
                all.into_iter()
                    .map(|h| h.join().unwrap())
                    .filter(|ok| *ok)
                    .count()
            });
            assert_eq!(pending_files(t.path()).len(), kept);
            lost += 4 - kept;
        }
        assert_eq!(lost, 0, "events not kept, of 800");
    }
}

/// An outbox entry another command can replay is never one still being written: a replay that runs while an entry is
/// queued must not find it empty, set it aside as malformed, and lose the event.
// only Unix trusts an outbox (owner check); elsewhere queue() refuses, pinned in outbox_off_unix_tests
#[cfg(all(test, unix))]
mod outbox_atomic_tests {
    use super::*;

    #[test]
    fn ob1_a_replay_while_an_entry_is_being_written_never_sets_it_aside() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().to_path_buf();
        let d2 = dir.clone();
        outbox_hook::set(Some(Box::new(move || {
            let _ = replay_outbox(&d2, 0);
        })));
        let pending = serde_json::json!({"x": 1});
        queue(&dir, &pending).unwrap();
        outbox_hook::set(None);
        let stuck: Vec<_> = std::fs::read_dir(dir.join("outbox/stuck"))
            .map(|it| it.filter_map(Result::ok).map(|e| e.file_name()).collect())
            .unwrap_or_default();
        assert!(
            stuck.is_empty(),
            "the entry was set aside while it was written: {stuck:?}"
        );
        let queued: Vec<String> = pending_files(&dir)
            .iter()
            .filter_map(|p| std::fs::read_to_string(p).ok())
            .collect();
        assert_eq!(
            queued,
            vec![pending.to_string()],
            "the queued entry is not in the outbox whole"
        );
    }
}

/// An entry leaves the queue in one step: at no moment has it two names, and nothing that is there is replaced.
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[allow(clippy::unwrap_used)]
mod outbox_move_tests {
    use super::*;

    /// Moves a file and a directory, each to a free name and then to a taken one, and gives how often an entry had two names.
    fn moved() -> u32 {
        let t = tempfile::tempdir().unwrap();
        let to = t.path().join("done");
        std::fs::create_dir(&to).unwrap();
        outbox_hook::take_two_names();
        for n in ["first", "second", "third"] {
            let (file, folder) = (t.path().join("1.json"), t.path().join("2.json"));
            std::fs::write(&file, n).unwrap();
            // an empty directory is what a plain rename of a directory would replace
            std::fs::create_dir(&folder).unwrap();
            move_into(&file, &to).unwrap();
            move_into(&folder, &to).unwrap();
            assert!(!file.exists() && !folder.exists(), "{n}");
        }
        for (name, text) in [
            ("1.json", "first"),
            ("1.json.1", "second"),
            ("1.json.2", "third"),
        ] {
            assert_eq!(std::fs::read_to_string(to.join(name)).unwrap(), text);
        }
        for name in ["2.json", "2.json.1", "2.json.2"] {
            assert!(to.join(name).is_dir(), "{name}");
        }
        assert_eq!(std::fs::read_dir(&to).unwrap().count(), 6);
        outbox_hook::take_two_names()
    }

    #[test]
    fn ob2_a_moved_entry_has_one_name_at_every_moment() {
        assert_eq!(moved(), 0, "moments with two names");
    }

    #[test]
    fn ob3_where_the_file_system_does_not_know_that_step_the_result_is_the_same() {
        outbox_hook::set_two_steps_only(true);
        assert!(outbox_hook::two_steps_only());
        assert_eq!(moved(), 3, "files moved by a link and a remove");
        outbox_hook::set_two_steps_only(false);
    }
}

/// Off Unix there is no owner check for the outbox yet, so no outbox is trusted: queue() refuses and writes no entry.
#[cfg(all(test, not(unix)))]
mod outbox_off_unix_tests {
    use super::*;

    #[test]
    fn queue_refuses_and_writes_no_entry_off_unix() {
        let t = tempfile::tempdir().unwrap();
        assert!(queue(t.path(), &serde_json::json!({"x": 1})).is_err());
        assert!(pending_files(t.path()).is_empty());
    }
}

/// For the fuzz target and the test over its seeds: no other build has it. The caller has put `data` in the files of `dir`. Names the
/// readers that accept `data`; what a reader accepts is written back as the node writes it and must read as the same again.
#[cfg(any(test, fuzzing))]
#[doc(hidden)]
#[allow(clippy::expect_used)]
pub fn fuzz_state_files(dir: &Path, data: &[u8]) -> Vec<&'static str> {
    let mut accepted = Vec::new();
    if let Ok(Some(newest)) = read_newest(dir) {
        accepted.push("newest");
        // this file has one written form, so nothing else may read as it
        let text = newest_text(newest.iter().map(|(k, t)| (k.as_str(), *t)));
        assert_eq!(text.as_bytes(), data, "the newest times have another form");
    }
    if let Some(t) = node_trust(dir) {
        accepted.push("trust");
        let subjects = |t: &NodeTrust| -> Map<String, Value> {
            let one = |(k, h): (&String, &String)| (k.clone(), json!(h));
            t.subjects.iter().map(one).collect()
        };
        let text = trust_text(&t.issuer, &t.audience, subjects(&t));
        std::fs::write(dir.join("work-trust.json"), &text).expect("written");
        let again = node_trust(dir).expect("the written trust reads");
        assert_eq!((&again.issuer, &again.audience), (&t.issuer, &t.audience));
        assert_eq!(subjects(&again), subjects(&t));
    }
    if entropa_tokens::revocation_list_stamp(data).is_some() {
        accepted.push("revocations");
    }
    let Ok(t) = std::str::from_utf8(data) else {
        return accepted;
    };
    if let Ok(d) = parse_directory(t) {
        accepted.push("directory");
        let again = parse_directory(&directory_text(&d)).expect("the written directory reads");
        assert_eq!(again.actors, d.actors);
    }
    if let Ok((meta, _)) = parse_request(t, 1_700_000_000) {
        accepted.push("request");
        assert_eq!(work_from_json(&work_json(&meta)), Some(meta));
    }
    if let Ok(v) = entropa_witness::strict_json::from_str(t) {
        if well_formed(&v) {
            accepted.push("outbox");
            let meta = work_from_json(&v["work"]).expect("well formed");
            // no field of the event is dropped on the way to the ledger
            for (k, kept) in work_json(&meta).as_object().expect("an object") {
                assert_eq!(kept, &v["work"][k], "work.{k}");
            }
        }
    }
    accepted
}

#[cfg(test)]
mod fuzz_seeds {
    use super::*;

    /// Every seed of the fuzz target is accepted by the readers its name says, so a seed that goes stale fails here. The newest
    /// times and the trust file are read only when they are owner-only, which is checked on Unix alone: elsewhere both are refused.
    #[test]
    fn every_seed_is_accepted_by_the_reader_it_is_for() {
        let seeds = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/state_files");
        let mut n = 0;
        for e in std::fs::read_dir(seeds).unwrap() {
            let p = e.unwrap().path();
            let name = p.file_name().unwrap().to_str().unwrap().to_string();
            let want: &[&str] = match name.as_str() {
                // kept as entries that are refused
                "directory" | "directory-valid" => &[],
                _ => match name.split('-').next().unwrap() {
                    "newest" | "trust" if !cfg!(unix) => &[],
                    "newest" => &["newest"],
                    "trust" => &["trust"],
                    "revocations" => &["revocations"],
                    "directory" => &["directory"],
                    "request" => &["request"],
                    "outbox" => &["outbox"],
                    other => panic!("no reader named for the seed {other}"),
                },
            };
            let data = std::fs::read(&p).unwrap();
            let dir = tempfile::tempdir().unwrap();
            for f in [NEWEST_FILE, "work-trust.json"] {
                std::fs::write(dir.path().join(f), &data).unwrap();
            }
            assert_eq!(fuzz_state_files(dir.path(), &data), want, "{name}");
            n += 1;
        }
        assert!(n >= 12, "only {n} seeds");
    }
}
