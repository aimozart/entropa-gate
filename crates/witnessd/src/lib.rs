//! # entropa-witnessd
//!
//! A checkpoint witness as a small service. The protocol and every check live in `entropa-witness`; this crate adds
//! the parts that need a machine: file-backed state with compare-and-swap, an HTTP interface, and configuration. It
//! fails closed, never echoes a request, and keeps no log content: only checkpoints (a root, a size, a time).

#[cfg(feature = "aws")]
pub mod s3;

use axum::extract::{DefaultBodyLimit, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::Router;
use entropa_core::key_read::HeldLock;
use entropa_core::{CheckpointSigner, SignError};
use entropa_witness::{
    log_id_for, LogConfig, State, StateStore, StoreError, Witness, WitnessError,
};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const MAX_BODY: usize = 66 * 1024;
pub(crate) const MAX_EVIDENCE_LINES: usize = 100;
/// The largest piece of evidence kept whole. A checkpoint with a post-quantum signature is about 11 KB.
const MAX_EVIDENCE_PIECE: usize = 64 * 1024;
/// The most an evidence log grows to.
const MAX_EVIDENCE_LOG: u64 = 4 * 1024 * 1024;
/// More than any [`left_out`] line takes. Room for one is kept for every line a log may still get.
const LEFT_OUT_ROOM: u64 = 512;

/// The logs this witness watches: `(public key hex, accept the first checkpoint on trust)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessConfig {
    /// Log public keys (lowercase hex) and their `allow_first` flag.
    pub logs: Vec<(String, bool)>,
}

/// A boxed signer usable wherever a concrete signer is expected.
struct BoxSigner(Box<dyn CheckpointSigner + Send + Sync>);

impl CheckpointSigner for BoxSigner {
    fn algorithm(&self) -> &'static str {
        self.0.algorithm()
    }
    fn pubkey_hex(&self) -> String {
        self.0.pubkey_hex()
    }
    fn try_sign_hex(&self, msg: &[u8]) -> Result<String, SignError> {
        self.0.try_sign_hex(msg)
    }
}

/// One step of writing a new state, in the order the store takes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncStep {
    /// The new state is forced to disk in its temporary file.
    FileSync,
    /// The temporary file replaces the state file.
    Rename,
    /// The directory entry of the replacement is forced to disk.
    DirSync,
}

/// Called before each step of a state write; an error stops the write there and the cosign is refused (no statement).
pub type SyncHook = Arc<dyn Fn(SyncStep) -> std::io::Result<()> + Send + Sync>;

/// State kept as one small file per log (`<log_id>.state`); the version tag is the hash of its content, so the
/// compare-and-swap detects any other writer. The in-process lock covers threads; an exclusive operating-system lock on
/// the directory's `.lock` file, held through each read-check-write, covers other processes on the same directory (on a
/// local disk; see the known limits for network and mounted volumes). One service instance is still expected.
pub struct FileStateStore {
    dir: PathBuf,
    lock: Mutex<()>,
    hook: Option<SyncHook>,
}

pub(crate) fn fail(m: &str) -> StoreError {
    StoreError::Failed(m.to_string())
}

pub(crate) fn check_id(log_id: &str) -> Result<(), StoreError> {
    let hex64 =
        |s: &str| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    // a v3 checkpoint's state is kept under `<log id>/<ledger id>`
    let ok = match log_id.split_once('/') {
        Some((log, ledger)) => hex64(log) && hex64(ledger),
        None => hex64(log_id),
    };
    if ok {
        Ok(())
    } else {
        Err(fail("bad log id"))
    }
}

/// The part of a state file's name: the id, with the `/` of a v3 id as `.` (never a directory).
fn file_id(log_id: &str) -> String {
    log_id.replace('/', ".")
}

impl FileStateStore {
    /// Open (and create) the state directory.
    pub fn open(dir: &Path) -> Result<Self, String> {
        std::fs::create_dir_all(dir)
            .map_err(|_| "cannot create the state directory".to_string())?;
        Ok(Self {
            dir: dir.to_path_buf(),
            lock: Mutex::new(()),
            hook: None,
        })
    }

    /// Open the state directory with a hook called before each step of every state write (see [`SyncStep`]).
    pub fn open_with_sync_hook(dir: &Path, hook: SyncHook) -> Result<Self, String> {
        let mut s = Self::open(dir)?;
        s.hook = Some(hook);
        Ok(s)
    }

    /// Take the directory's exclusive lock (waiting for another process that holds it); released when the handle is
    /// dropped, on every path. A lock that cannot be taken refuses the write.
    fn dir_lock(&self) -> Result<HeldLock, StoreError> {
        let at = self.dir.join(".lock");
        let f = entropa_core::key_read::open_lock(&at, || {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&at)
        })
        .map_err(|_| fail("cannot take the state lock"))?;
        f.lock().map_err(|_| fail("cannot take the state lock"))?;
        Ok(HeldLock::of(f))
    }

    fn step(&self, step: SyncStep) -> Result<(), StoreError> {
        match &self.hook {
            Some(h) => h(step).map_err(|_| fail("cannot write the state")),
            None => Ok(()),
        }
    }

    fn read(&self, log_id: &str) -> Result<Option<(State, Option<u64>, String)>, StoreError> {
        check_id(log_id)?;
        let p = self.dir.join(format!("{}.state", file_id(log_id)));
        let text = match std::fs::read_to_string(&p) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(fail("cannot read the state")),
        };
        let (state, ts) = parse_state(&text)?;
        Ok(Some((
            state,
            ts,
            hex::encode(blake3::hash(text.as_bytes()).as_bytes()),
        )))
    }

    fn write(
        &self,
        log_id: &str,
        expected: Option<&str>,
        new: &State,
        log_timestamp: Option<u64>,
    ) -> Result<(), StoreError> {
        let _g = self.lock.lock().map_err(|_| fail("lock"))?;
        check_id(log_id)?;
        let _os = self.dir_lock()?;
        let current = self.read(log_id)?.map(|(_, _, v)| v);
        if current.as_deref() != expected {
            return Err(StoreError::Conflict);
        }
        let p = self.dir.join(format!("{}.state", file_id(log_id)));
        let tmp = self.dir.join(format!("{}.tmp", file_id(log_id)));
        // on disk before the caller can return a statement for it: sync the file, rename, sync the directory
        // what a stop left at that name goes away first, so a link or a second name of another file is never written through
        match std::fs::remove_file(&tmp) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(fail("cannot write the state"));
            }
            _ => {}
        }
        let mut f = std::fs::File::create_new(&tmp).map_err(|_| fail("cannot write the state"))?;
        use std::io::Write;
        f.write_all(state_text(new, log_timestamp).as_bytes())
            .map_err(|_| fail("cannot write the state"))?;
        self.step(SyncStep::FileSync)?;
        f.sync_all().map_err(|_| fail("cannot write the state"))?;
        drop(f);
        self.step(SyncStep::Rename)?;
        std::fs::rename(&tmp, &p).map_err(|_| fail("cannot replace the state"))?;
        self.step(SyncStep::DirSync)?;
        sync_dir(&self.dir).map_err(|_| fail("cannot write the state"))
    }
}

/// A stored state as text: `<size> <root hex>` and, since checkpoint timestamps are kept, ` <last log timestamp>`.
pub(crate) fn state_text(new: &State, log_timestamp: Option<u64>) -> String {
    match log_timestamp {
        Some(t) => format!("{} {} {t}\n", new.size, hex::encode(new.root)),
        None => format!("{} {}\n", new.size, hex::encode(new.root)),
    }
}

/// Read a stored state: exactly the text [`state_text`] writes (`<size> <64 lowercase hex>` and, since checkpoint
/// timestamps are kept, ` <time>`; numbers without leading zeros), with its final newline: without it a cut time would read as an earlier one. A state written
/// before timestamps were kept has none (`None`). Any other text is a corrupt state (fail closed).
pub(crate) fn parse_state(text: &str) -> Result<(State, Option<u64>), StoreError> {
    let corrupt = || fail("corrupt state");
    let body = text.strip_suffix('\n').ok_or_else(corrupt)?;
    let parts: Vec<&str> = body.split(' ').collect();
    let number = |t: &str| -> Option<u64> {
        let digits = !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
        if !digits || (t.len() > 1 && t.starts_with('0')) {
            return None;
        }
        t.parse().ok()
    };
    let (size_t, root_t, time_t) = match parts.as_slice() {
        [s, r] => (*s, *r, None),
        [s, r, t] => (*s, *r, Some(*t)),
        _ => return Err(corrupt()),
    };
    let size = usize::try_from(number(size_t).ok_or_else(corrupt)?).map_err(|_| corrupt())?;
    if root_t.len() != 64
        || !root_t
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(corrupt());
    }
    let mut root = [0u8; 32];
    hex::decode_to_slice(root_t, &mut root).map_err(|_| corrupt())?;
    let ts = match time_t {
        None => None,
        Some(t) => Some(number(t).ok_or_else(corrupt)?),
    };
    Ok((State { size, root }, ts))
}

impl StateStore for FileStateStore {
    fn stores_time(&self) -> bool {
        true
    }
    fn get(&self, log_id: &str) -> Result<Option<(State, String)>, StoreError> {
        Ok(self.get_with_time(log_id)?.map(|(s, _, v)| (s, v)))
    }

    fn compare_and_swap(
        &self,
        log_id: &str,
        expected: Option<&str>,
        new: &State,
    ) -> Result<(), StoreError> {
        self.write(log_id, expected, new, None)
    }

    fn get_with_time(
        &self,
        log_id: &str,
    ) -> Result<Option<(State, Option<u64>, String)>, StoreError> {
        let _g = self.lock.lock().map_err(|_| fail("lock"))?;
        self.read(log_id)
    }

    fn compare_and_swap_with_time(
        &self,
        log_id: &str,
        expected: Option<&str>,
        new: &State,
        log_timestamp: u64,
    ) -> Result<(), StoreError> {
        self.write(log_id, expected, new, Some(log_timestamp))
    }

    fn record_equivocation(&self, log_id: &str, evidence: &str) -> Result<(), StoreError> {
        check_id(log_id)?;
        let _g = self.lock.lock().map_err(|_| fail("lock"))?;
        let name = format!("{}.equivocation.log", file_id(log_id));
        let p = self.dir.join(&name);
        let kept = self.dir_lock().and_then(|_os| {
            add_evidence(&p, log_id, evidence).map_err(|_| fail("cannot record evidence"))
        });
        match kept {
            Ok(true) => {}
            Ok(false) => say_not_kept(&p.to_string_lossy(), log_id, &name, "is full"),
            Err(_) => say_not_kept(
                &p.to_string_lossy(),
                log_id,
                &name,
                "cannot be read or written",
            ),
        }
        kept.map(|_| ())
    }
}

/// Add a piece of evidence to the log at `p`; `false` when the log is full. A log that cannot be read takes no more, so its limits
/// always hold.
fn add_evidence(p: &Path, log_id: &str, evidence: &str) -> std::io::Result<bool> {
    let so_far = evidence_so_far(p)?;
    let (n, bytes, cut) = so_far.unwrap_or((0, 0, false));
    if n >= MAX_EVIDENCE_LINES {
        return Ok(false); // capped so a flood of bad proofs cannot grow the file without bound
    }
    let kept_free = (MAX_EVIDENCE_LINES - n) as u64 * LEFT_OUT_ROOM;
    let room = MAX_EVIDENCE_LOG.saturating_sub(bytes + kept_free);
    let mut o = std::fs::OpenOptions::new();
    // made only when new: through a link that leads nowhere it would be made somewhere else
    o.append(true).create_new(so_far.is_none());
    // a last line cut by a crash is ended first, so that this piece does not become part of it
    let before = if cut { "\n" } else { "" };
    let line = format!("{before}{}\n", evidence_line(log_id, evidence, room));
    std::io::Write::write_all(&mut o.open(p)?, line.as_bytes())?;
    Ok(true)
}

/// Say on stderr that evidence against `log_id` was not kept: once in this process for each log (`at` tells them apart), since whoever
/// sends conflicting checkpoints could otherwise fill the service's own log. Nothing of the evidence is said.
pub(crate) fn say_not_kept(at: &str, log_id: &str, name: &str, why: &str) {
    static SAID: Mutex<std::collections::BTreeSet<String>> =
        Mutex::new(std::collections::BTreeSet::new());
    if SAID.lock().is_ok_and(|mut s| s.insert(at.to_string())) {
        // never a panic when stderr takes nothing: the store's lock is held here, and no state could be written after it
        let _ = std::io::Write::write_all(
            &mut std::io::stderr(),
            format!(
                "witness evidence against log {log_id} was not kept: {name} {why} (said once)\n"
            )
            .as_bytes(),
        );
    }
}

/// The line kept for a piece of evidence: the piece on one line, or, when it is too large or more than `room`, its hash and size,
/// so that a refused contradiction never goes unrecorded for its size.
pub(crate) fn evidence_line(log_id: &str, evidence: &str, room: u64) -> String {
    if evidence.len() <= MAX_EVIDENCE_PIECE && (evidence.len() as u64) < room {
        return evidence.replace(['\n', '\r'], " ");
    }
    left_out(log_id, evidence)
}

fn left_out(log_id: &str, evidence: &str) -> String {
    serde_json::json!({
        "type": "witness.evidence.left_out",
        "log_id": log_id,
        "blake3": hex::encode(blake3::hash(evidence.as_bytes()).as_bytes()),
        "bytes": evidence.len(),
    })
    .to_string()
}

/// The lines and bytes of the evidence log at `p` and whether its last line was cut, `None` when there is none. Only a plain file is one, never a link to one: the
/// evidence would be written into a file somewhere else.
fn evidence_so_far(p: &Path) -> std::io::Result<Option<(usize, u64, bool)>> {
    match std::fs::symlink_metadata(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
        Ok(m) if !m.is_file() => {
            let e = std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a plain file");
            return Err(e);
        }
        Ok(_) => {}
    }
    // counted as bytes (it need not be text), in parts: a log from before its size was limited may be large
    let mut f = entropa_core::key_read::open_regular(p)?;
    let (mut ends, mut bytes, mut last) = (0, 0u64, b'\n');
    let mut part = vec![0; 64 * 1024];
    loop {
        let n = std::io::Read::read(&mut f, &mut part)?;
        let Some(read) = part.get(..n).filter(|r| !r.is_empty()) else {
            let cut = last != b'\n';
            return Ok(Some((ends + usize::from(cut), bytes, cut)));
        };
        ends += read.iter().filter(|b| **b == b'\n').count();
        bytes += n as u64;
        last = read.last().copied().unwrap_or(last);
    }
}

/// Force a directory's entries (a rename into it) to disk.
#[cfg(unix)]
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

/// Off Unix a directory cannot be opened to be synced; the rename is left to the file system (see the known limits).
#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

/// A boxed state store, so the HTTP layer is the same for files, S3 or anything else that implements the trait.
struct BoxStore(Box<dyn StateStore + Send + Sync>);

impl StateStore for BoxStore {
    fn get(&self, log_id: &str) -> Result<Option<(State, String)>, StoreError> {
        self.0.get(log_id)
    }
    fn compare_and_swap(
        &self,
        log_id: &str,
        expected: Option<&str>,
        new: &State,
    ) -> Result<(), StoreError> {
        self.0.compare_and_swap(log_id, expected, new)
    }
    fn record_equivocation(&self, log_id: &str, evidence: &str) -> Result<(), StoreError> {
        self.0.record_equivocation(log_id, evidence)
    }
    fn stores_time(&self) -> bool {
        self.0.stores_time()
    }
    fn get_with_time(
        &self,
        log_id: &str,
    ) -> Result<Option<(State, Option<u64>, String)>, StoreError> {
        self.0.get_with_time(log_id)
    }
    fn compare_and_swap_with_time(
        &self,
        log_id: &str,
        expected: Option<&str>,
        new: &State,
        log_timestamp: u64,
    ) -> Result<(), StoreError> {
        self.0
            .compare_and_swap_with_time(log_id, expected, new, log_timestamp)
    }
}

/// How far (seconds) a checkpoint's timestamp may be ahead of the witness clock, from the value of
/// WITNESS_MAX_FUTURE_SECS: unset or empty means the default (600); anything but a whole number is refused (the service
/// does not start), never replaced by the default.
pub fn max_future_secs(value: Option<&str>) -> Result<u64, String> {
    match value {
        None | Some("") => Ok(entropa_witness::DEFAULT_MAX_FUTURE_SECS),
        Some(v) if v.bytes().all(|b| b.is_ascii_digit()) => v.parse::<u64>().map_err(|_| {
            "WITNESS_MAX_FUTURE_SECS must be a whole number of seconds: refusing to start"
                .to_string()
        }),
        Some(_) => Err(
            "WITNESS_MAX_FUTURE_SECS must be a whole number of seconds: refusing to start"
                .to_string(),
        ),
    }
}

/// Whether the checkpoint time rule (never dated before the last cosigned checkpoint) is active for a state store that
/// does (`store_keeps_times`) or does not keep checkpoint times, from the value of WITNESS_REQUIRE_TIME: the start-up line
/// to log, or the refusal to start.
pub fn time_rule(store_keeps_times: bool, require: Option<&str>) -> Result<String, String> {
    let required = match require {
        None | Some("") => false,
        Some("1") => true,
        Some(_) => {
            return Err(
                "WITNESS_REQUIRE_TIME must be unset or exactly 1: refusing to start".to_string(),
            )
        }
    };
    match (store_keeps_times, required) {
        (true, _) => Ok(
            "witness time rule: active (the state store keeps checkpoint times; a checkpoint dated before the last \
             cosigned one is refused)"
                .to_string(),
        ),
        (false, false) => Ok(
            "witness time rule: inactive (this state store keeps no checkpoint times, so a checkpoint dated before the \
             last cosigned one is not refused; WITNESS_REQUIRE_TIME=1 refuses such a store)"
                .to_string(),
        ),
        (false, true) => Err(
            "WITNESS_REQUIRE_TIME=1 but the state store keeps no checkpoint times: refusing to start".to_string(),
        ),
    }
}

type Shared = Arc<Witness<BoxStore, BoxSigner>>;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn status(e: &WitnessError) -> (StatusCode, &'static str) {
    match e {
        WitnessError::Invalid(_) | WitnessError::NotImplemented => {
            (StatusCode::BAD_REQUEST, "invalid request")
        }
        WitnessError::Limit(_) => (StatusCode::PAYLOAD_TOO_LARGE, "too large"),
        WitnessError::UnknownLog => (StatusCode::NOT_FOUND, "unknown log"),
        WitnessError::BadSignature => (StatusCode::FORBIDDEN, "bad signature"),
        WitnessError::FirstNotAllowed => (StatusCode::CONFLICT, "first checkpoint not accepted"),
        WitnessError::Rollback => (StatusCode::CONFLICT, "rollback"),
        WitnessError::LedgerNotAccepted => (StatusCode::CONFLICT, "ledger not accepted"),
        WitnessError::Equivocation => (StatusCode::CONFLICT, "equivocation"),
        WitnessError::BadConsistency => (StatusCode::CONFLICT, "inconsistent"),
        WitnessError::StoreConflict => (StatusCode::SERVICE_UNAVAILABLE, "retry"),
        WitnessError::TimestampInFuture => (StatusCode::CONFLICT, "timestamp in the future"),
        WitnessError::TimestampBackwards => {
            (StatusCode::CONFLICT, "timestamp before the stored one")
        }
        WitnessError::Store(_) | WitnessError::Sign(_) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "internal")
        }
    }
}

async fn cosign(AxState(w): AxState<Shared>, body: String) -> (StatusCode, String) {
    match tokio::task::spawn_blocking(move || w.cosign(&body, now())).await {
        Ok(Ok(statement)) => (StatusCode::OK, statement),
        Ok(Err(e)) => {
            let (c, m) = status(&e);
            (c, format!("{{\"error\":\"{m}\"}}"))
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "{\"error\":\"internal\"}".to_string(),
        ),
    }
}

async fn pubkey(AxState(w): AxState<Shared>) -> String {
    w.pubkey_hex()
}

/// Build the HTTP application: `POST /v1/cosign`, `GET /v1/pubkey`, `GET /healthz`.
pub fn app<S>(
    cfg: WitnessConfig,
    store: S,
    signer: Box<dyn CheckpointSigner + Send + Sync>,
) -> Result<Router, String>
where
    S: StateStore + Send + Sync + 'static,
{
    app_with_ledgers(cfg, Vec::new(), store, signer)
}

/// [`app`] with the v3 ledger lists: `(log public key hex, ledger ids)`. A log with a list takes v3 checkpoints of those
/// ledgers only; a log without one takes no v3 checkpoint. A bad list is a start-up error.
pub fn app_with_ledgers<S>(
    cfg: WitnessConfig,
    v3_ledgers: Vec<(String, Vec<String>)>,
    store: S,
    signer: Box<dyn CheckpointSigner + Send + Sync>,
) -> Result<Router, String>
where
    S: StateStore + Send + Sync + 'static,
{
    let logs = cfg
        .logs
        .into_iter()
        .map(|(pubkey_hex, allow_first)| LogConfig {
            log_id: log_id_for(&pubkey_hex),
            pubkey_hex,
            allow_first,
        })
        .collect();
    let raw_future = std::env::var_os("WITNESS_MAX_FUTURE_SECS");
    let future = max_future_secs(entropa_core::env_text::env_text(
        "WITNESS_MAX_FUTURE_SECS",
        raw_future.as_deref(),
    )?)?;
    let raw_require = std::env::var_os("WITNESS_REQUIRE_TIME");
    let rule = time_rule(
        store.stores_time(),
        entropa_core::env_text::env_text("WITNESS_REQUIRE_TIME", raw_require.as_deref())?,
    )?;
    eprintln!("{rule}");
    let w = Witness::new(logs, BoxStore(Box::new(store)), BoxSigner(signer))
        .map_err(|e| format!("bad configuration: {e:?}"))?
        .with_max_future_secs(future);
    let mut w = w;
    for (pubkey_hex, ledgers) in &v3_ledgers {
        w = w
            .with_v3_ledgers(&log_id_for(pubkey_hex), ledgers)
            .map_err(|e| format!("bad configuration: {e:?}"))?;
    }
    Ok(Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/pubkey", get(pubkey))
        .route("/v1/cosign", post(cosign))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(Arc::new(w)))
}

/// Where the witness key file comes from: strict (the default; the file must be owner-only) or a platform secret volume
/// (`WITNESS_KEY_MOUNT=secret-volume`), whose file mode the platform sets and the witness then does not check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyMount {
    /// The default: the key file must be owner-only.
    Strict,
    /// A platform secret volume: the file mode is not checked, and that is logged at start.
    SecretVolume,
}

/// Read `WITNESS_KEY_MOUNT`: unset is strict, `secret-volume` is a secret volume, any other value is refused.
pub fn key_mount(value: Option<&str>) -> Result<KeyMount, String> {
    match value {
        None => Ok(KeyMount::Strict),
        Some("secret-volume") => Ok(KeyMount::SecretVolume),
        Some(_) => Err("WITNESS_KEY_MOUNT must be unset or exactly secret-volume".to_string()),
    }
}

/// Whether the key file may be used. `private`: on Unix, neither group nor others can read it. Off Unix no key file is used
/// (no owner-only access check there yet). With a secret volume the file mode is not checked, and the returned line says so
/// (the caller logs it at start).
pub fn key_file_allowed(
    private: bool,
    unix: bool,
    mount: KeyMount,
) -> Result<Option<&'static str>, String> {
    if !unix {
        return Err(
            "key files are not supported on this platform yet (no owner-only access check)"
                .to_string(),
        );
    }
    match mount {
        KeyMount::SecretVolume => Ok(Some(
            "WITNESS_KEY_MOUNT=secret-volume: the key file's mode is not checked, because a platform secret volume sets it",
        )),
        KeyMount::Strict if private => Ok(None),
        KeyMount::Strict => Err("the key file must not be readable by group or others (chmod 600); for a platform secret volume set WITNESS_KEY_MOUNT=secret-volume".to_string()),
    }
}

/// The server's connection limits (each settable by operators; a value that is not a positive whole number keeps the
/// default).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServeLimits {
    /// A client must send a request's whole header block within this (WITNESS_HEADER_TIMEOUT_SECS, default 10).
    pub header: std::time::Duration,
    /// A request body must arrive within this (WITNESS_BODY_TIMEOUT_SECS, default 30).
    pub body: std::time::Duration,
    /// At most this many connections are served at once; more wait to be accepted (WITNESS_MAX_CONNECTIONS, default 64).
    pub max_connections: usize,
}

impl ServeLimits {
    /// The limits from the environment, defaults where unset or not a positive whole number.
    pub fn from_env() -> Self {
        let num = |k: &str, default: u64| {
            std::env::var(k)
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|n| *n > 0)
                .unwrap_or(default)
        };
        ServeLimits {
            header: std::time::Duration::from_secs(num("WITNESS_HEADER_TIMEOUT_SECS", 10)),
            body: std::time::Duration::from_secs(num("WITNESS_BODY_TIMEOUT_SECS", 30)),
            max_connections: usize::try_from(num("WITNESS_MAX_CONNECTIONS", 64)).unwrap_or(64),
        }
    }
}

/// Serve `router` on `listener` within `limits`, through the shared serving layer: one request per connection, a write
/// that makes no progress for 5 s ends it, and it cannot be written to after the header limit plus the body limit plus 5 s
/// (45 s by default).
pub async fn serve(
    listener: tokio::net::TcpListener,
    router: Router,
    limits: ServeLimits,
) -> Result<(), String> {
    let shared = entropa_http_limits::Limits::new(
        limits.header,
        limits.body,
        limits.max_connections,
        MAX_BODY,
    );
    entropa_http_limits::serve(listener, router, shared).await
}

#[cfg(test)]
mod state_text_props {
    //! The stored-state reader: any text is read or refused with the one closed error, never a panic; a state and its time
    //! survive the writer and the reader; and the only text read is the writer's own. PR-time cases are few; set WTP_CASES
    //! for more.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use proptest::prelude::*;

    fn cases() -> u32 {
        std::env::var("WTP_CASES")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(10_000)
    }

    /// Text near the stored-state shape: numbers with signs and leading zeros, hex of every case and length, every kind
    /// of whitespace, extra tokens, and arbitrary characters.
    fn near_state() -> impl Strategy<Value = String> {
        let token = prop_oneof![
            "[+-]?[0-9]{1,22}",
            "[0-9a-fA-F]{60,68}",
            "[0-9a-f]{64}",
            "[ \t\r\n\u{a0}]{0,3}",
            any::<String>(),
        ];
        proptest::collection::vec(token, 0..6).prop_map(|t| t.join(" "))
    }

    fn state() -> impl Strategy<Value = (State, Option<u64>)> {
        (
            any::<usize>(),
            any::<[u8; 32]>(),
            proptest::option::of(any::<u64>()),
        )
            .prop_map(|(size, root, t)| (State { size, root }, t))
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(cases()))]

        #[test]
        fn wtp1_any_text_is_read_or_refused_with_the_closed_error(text in prop_oneof![near_state(), any::<String>()]) {
            if let Err(e) = parse_state(&text) {
                prop_assert_eq!(format!("{e:?}"), format!("{:?}", fail("corrupt state")));
            }
        }

        #[test]
        fn wtp2_a_state_and_its_time_survive_the_writer_and_the_reader((st, t) in state()) {
            let back = parse_state(&state_text(&st, t)).unwrap();
            prop_assert_eq!(back, (st, t));
        }

        #[test]
        fn wtp4_a_state_cut_anywhere_is_refused((st, t) in state()) {
            let whole = state_text(&st, t);
            for k in 0..whole.len() {
                let got = parse_state(&whole[..k]);
                prop_assert!(got.is_err(), "{:?} reads as {:?}", &whole[..k], got);
            }
        }

        #[test]
        fn wtp3_the_only_text_read_is_the_writers_own(text in near_state()) {
            if let Ok((st, t)) = parse_state(&text) {
                prop_assert_eq!(
                    &text, &state_text(&st, t),
                    "text read but not the writer's form"
                );
            }
        }
    }
}

/// For the fuzz target and the test over its seeds: no other build has it. Whether the text is accepted; then it must be what the
/// service writes for that state.
#[cfg(any(test, fuzzing))]
#[doc(hidden)]
pub fn fuzz_state_text(text: &str) -> bool {
    let Ok((state, time)) = parse_state(text) else {
        return false;
    };
    assert_eq!(state_text(&state, time), text);
    true
}

#[cfg(test)]
mod fuzz_seeds {
    #[test]
    fn every_seed_is_accepted() {
        let seeds = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/seeds/state_text");
        let mut n = 0;
        for e in std::fs::read_dir(seeds).unwrap() {
            let p = e.unwrap().path();
            let text = std::fs::read_to_string(&p).unwrap();
            assert!(super::fuzz_state_text(&text), "{}", p.display());
            n += 1;
        }
        assert!(n >= 4, "only {n} seeds");
    }
}
