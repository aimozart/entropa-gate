//! Library behind the `entropa-platinum` CLI and service: records platinum-layer AI decisions as signed, data-minimal ledger events.
//!
//! ```text
//! entropa-platinum init   DIR   create the key (mode 0600) and the ledger store
//! entropa-platinum log    DIR   read one JSON request on stdin, append a signed event + checkpoint
//! entropa-platinum verify DIR   re-read everything and check every signature and checkpoint
//! entropa-platinum pubkey DIR   print the public key (hex)
//! ```
//!
//! The raw question, SQL, rows and answers are hashed and dropped; only the hash, closed codes and
//! model counts are stored (docs/ARCHITECTURE-EXPLORER.md). The local key is a demo key kept in a
//! file; the online stage uses a managed KMS key instead.

use entropa_core::merkle::leaf_hash;
use entropa_core::transparency_log::decode_record;
use entropa_core::{CheckpointSigner, Probe};
use entropa_ledger::{decode_event, plain_english, EventFields, FileStore, Kind, LedgerStore};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub mod lease;
pub mod lease_gcs;
pub mod serve;
mod witnesses;
#[cfg(fuzzing)]
#[doc(hidden)]
pub use witnesses::fuzz_load_state;
pub use witnesses::{
    ask_witnesses, plan_sync, read_statements, sync_witnesses, write_back, Statements, SyncPlan,
    WitnessReply,
};

/// Result with a short, input-free error text.
pub type Res<T> = Result<T, String>;

fn fail<T>(msg: &str) -> Res<T> {
    Err(msg.to_string())
}

/// The three ledgers of a node; each signs with its own key (KEYS1, a stage record (not published)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ledger {
    /// The AI-decision ledger.
    Decisions,
    /// The evidence ledger.
    Evidence,
    /// The council ledger (its key is optional).
    Council,
}

impl Ledger {
    /// All ledgers, in report order.
    pub const ALL: [Ledger; 3] = [Ledger::Decisions, Ledger::Evidence, Ledger::Council];

    /// Parse the command-line name.
    pub fn parse(s: &str) -> Option<Ledger> {
        match s {
            "decisions" => Some(Ledger::Decisions),
            "evidence" => Some(Ledger::Evidence),
            "council" => Some(Ledger::Council),
            _ => None,
        }
    }

    /// The command-line name.
    pub fn name(self) -> &'static str {
        match self {
            Ledger::Decisions => "decisions",
            Ledger::Evidence => "evidence",
            Ledger::Council => "council",
        }
    }

    fn file(self) -> &'static str {
        match self {
            Ledger::Decisions => "decisions.key",
            Ledger::Evidence => "evidence.key",
            Ledger::Council => "council.key",
        }
    }

    fn env(self) -> &'static str {
        match self {
            Ledger::Decisions => "PLATINUM_KEY_FILE_DECISIONS",
            Ledger::Evidence => "PLATINUM_KEY_FILE_EVIDENCE",
            Ledger::Council => "PLATINUM_KEY_FILE_COUNCIL",
        }
    }
}

/// Where a ledger's key came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySource {
    /// The ledger's own key (file in the node directory, or `PLATINUM_KEY_FILE_<LEDGER>`).
    Own,
    /// The legacy key shared by the ledgers (`platinum.key` or `PLATINUM_KEY_FILE`): a migration state.
    LegacyShared,
}

fn legacy_path(dir: &Path) -> PathBuf {
    dir.join("platinum.key")
}

/// The key file for `ledger` and its source: its own env override, its own file, the legacy env override, the legacy file.
fn key_location(dir: &Path, ledger: Ledger) -> Option<(PathBuf, KeySource, bool)> {
    if let Some(p) = std::env::var_os(ledger.env()).map(PathBuf::from) {
        return Some((p, KeySource::Own, true));
    }
    let own = dir.join(ledger.file());
    if own.exists() {
        return Some((own, KeySource::Own, false));
    }
    if let Some(p) = std::env::var_os("PLATINUM_KEY_FILE").map(PathBuf::from) {
        return Some((p, KeySource::LegacyShared, true));
    }
    let legacy = legacy_path(dir);
    legacy
        .exists()
        .then_some((legacy, KeySource::LegacyShared, false))
}

/// Unix: a key file is private when neither group nor others may read or write it (mode & 0o077 == 0).
#[cfg(unix)]
fn key_file_private(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o077 == 0
}

/// Other platforms have no owner-only check here yet, so no key file is accepted (fail closed).
#[cfg(not(unix))]
fn key_file_private(_meta: &std::fs::Metadata) -> bool {
    false
}

/// Unix: open the key file once (never following a link at the node's own path, never blocking on a FIFO), check the OPEN
/// file (a regular file and, at the node's own path, owner-only and owned by the user running the node), and read the key
/// from that same handle into memory that is wiped when it goes out of scope.
#[cfg(unix)]
fn read_probe(path: &Path, external: bool) -> Res<Probe> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let mut flags = libc::O_NONBLOCK | libc::O_CLOEXEC;
    if !external {
        flags |= libc::O_NOFOLLOW;
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .map_err(|e| match (e.kind(), e.raw_os_error()) {
            (std::io::ErrorKind::NotFound, _) => "no key file (run init first)".to_string(),
            (_, Some(libc::ELOOP)) => "a link at the key path is refused".to_string(),
            _ => "cannot read the key file".to_string(),
        })?;
    let meta = f
        .metadata()
        .map_err(|_| "cannot read the key file".to_string())?;
    if !meta.is_file() {
        return fail("cannot read the key file");
    }
    // an external path points at a mounted secret (a managed secret store sets its own permissions and links)
    if !external {
        if !key_file_private(&meta) {
            return fail("the key file must not be readable by group or others (chmod 600)");
        }
        if meta.uid() != rustix::process::geteuid().as_raw() {
            return fail("the key file must belong to the user running the node");
        }
    }
    let mut seed = zeroize::Zeroizing::new(String::new());
    f.take(4096)
        .read_to_string(&mut seed)
        .map_err(|_| "cannot read the key file".to_string())?;
    Probe::from_signing_key_hex(seed.trim())
        .ok_or_else(|| "the key file is not a valid key".to_string())
}

/// Other platforms: opened once, checked on the open file and read from it.
#[cfg(not(unix))]
fn read_probe(path: &Path, external: bool) -> Res<Probe> {
    use entropa_core::key_read::{read_checked, KeyRead};
    // opened once: checked on the open file and read from it. An external path points at a mounted secret (a managed secret
    // store sets its own permissions), so only its mode is not checked.
    let seed = match read_checked(path, |m| external || key_file_private(m)) {
        KeyRead::Text(t) => t,
        KeyRead::Missing => return fail("no key file (run init first)"),
        KeyRead::NotPrivate => {
            return fail("the key file must not be readable by group or others (chmod 600)")
        }
        KeyRead::NotAFile | KeyRead::Unreadable => return fail("cannot read the key file"),
    };
    let seed = zeroize::Zeroizing::new(seed);
    Probe::from_signing_key_hex(seed.trim())
        .ok_or_else(|| "the key file is not a valid key".to_string())
}

/// Load the signing key of `ledger` and where it came from.
pub fn load_probe_for(dir: &Path, ledger: Ledger) -> Res<(Probe, KeySource)> {
    let (p, src, ext) =
        key_location(dir, ledger).ok_or_else(|| "no key file (run init first)".to_string())?;
    Ok((read_probe(&p, ext)?, src))
}

/// Load the AI-decision ledger's signing key (kept for callers that name no ledger).
pub fn load_probe(dir: &Path) -> Res<Probe> {
    Ok(load_probe_for(dir, Ledger::Decisions)?.0)
}

/// The signer of one ledger: a Google Cloud KMS ML-DSA-65 key when `ENTROPA_GCP_KMS_KEY` names one (one key for all
/// ledgers, a limit of KEYS1), otherwise the ledger's own key, otherwise the legacy shared key.
pub fn node_signer_for(dir: &Path, ledger: Ledger) -> Res<Box<dyn CheckpointSigner>> {
    if std::env::var_os("ENTROPA_GCP_KMS_KEY").is_some() {
        let cfg = entropa_kms::gcp::GcpKmsConfig::from_vars(|k| std::env::var(k).ok())
            .map_err(|e| e.to_string())?;
        let signer = entropa_kms::KmsSigner::new(
            entropa_kms::gcp::GcpKmsClient::new(cfg),
            entropa_kms::KeySpec::MlDsa65,
        )
        .map_err(|e| e.to_string())?;
        return Ok(Box::new(signer));
    }
    Ok(Box::new(load_probe_for(dir, ledger)?.0))
}

/// A signer that a server can share between requests.
pub type SharedSigner = std::sync::Arc<dyn CheckpointSigner + Send + Sync>;

/// Like [`node_signer_for`], as a [`SharedSigner`]: a server loads each ledger's signer once, at start.
pub fn shared_signer_for(dir: &Path, ledger: Ledger) -> Res<SharedSigner> {
    if std::env::var_os("ENTROPA_GCP_KMS_KEY").is_some() {
        let cfg = entropa_kms::gcp::GcpKmsConfig::from_vars(|k| std::env::var(k).ok())
            .map_err(|e| e.to_string())?;
        let signer = entropa_kms::KmsSigner::new(
            entropa_kms::gcp::GcpKmsClient::new(cfg),
            entropa_kms::KeySpec::MlDsa65,
        )
        .map_err(|e| e.to_string())?;
        return Ok(std::sync::Arc::new(signer));
    }
    Ok(std::sync::Arc::new(load_probe_for(dir, ledger)?.0))
}

/// The AI-decision ledger's signer (the node's default; see [`node_signer_for`]).
pub fn node_signer(dir: &Path) -> Res<Box<dyn CheckpointSigner>> {
    node_signer_for(dir, Ledger::Decisions)
}

/// Unix: write a new key file with mode 0600, durably (absent or whole after a crash, its name synced), refusing an existing file.
#[cfg(unix)]
fn new_private_file(path: &Path, bytes: &[u8]) -> Res<()> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
        return fail("cannot create the key file (it may already exist)");
    };
    entropa_ledger::durable::create_new_durably(dir, name, bytes, 0o600).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            "cannot create the key file (it may already exist)".to_string()
        } else {
            "cannot write the key file".to_string()
        }
    })
}

/// Other platforms: no owner-only access check yet, so no key file is created (fail closed).
#[cfg(not(unix))]
fn new_private_file(_path: &Path, _bytes: &[u8]) -> Res<()> {
    fail("key files are not supported on this platform yet (no owner-only access check)")
}

fn write_new_key(path: &Path) -> Res<()> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|_| "no random source".to_string())?;
    new_private_file(path, format!("{}\n", hex::encode(seed)).as_bytes())
}

/// The key file names a node directory can hold: each ledger's own and the legacy shared one.
const KEY_FILE_NAMES: [&str; 4] = [
    "decisions.key",
    "evidence.key",
    "council.key",
    "platinum.key",
];

/// The key file a name of the exact form `.<key file>.tmp-<digits>-<digits>` (the durable writer's temporary name) belongs to.
fn temporary_copy_of(name: &str) -> Option<&'static str> {
    let rest = name.strip_prefix('.')?;
    KEY_FILE_NAMES.iter().copied().find(|k| {
        rest.strip_prefix(k)
            .and_then(|r| r.strip_prefix(".tmp-"))
            .and_then(|r| r.split_once('-'))
            .is_some_and(|(a, b)| {
                [a, b]
                    .iter()
                    .all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()))
            })
    })
}

/// Look in the node directory `dir` (not below it) for copies of a key file that a crash left under the writer's temporary
/// name (`.<key file>.tmp-<pid>-<n>`, between linking the new key to its name and removing the temporary one). A copy that is a
/// regular file on the same device and inode as the key file it names is removed (the directory is synced after); every
/// other name of that pattern is left as it is (a link is never followed; another file may be the only copy of a key) and
/// reported. One line per name, sorted by name; nothing else is read or touched. Run only by the commands that write keys.
#[cfg(unix)]
pub fn sweep_key_copies(dir: &Path) -> Vec<String> {
    use std::os::unix::fs::MetadataExt;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<(String, &'static str)> = entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter_map(|n| temporary_copy_of(&n).map(|k| (n, k)))
        .collect();
    names.sort();
    let mut lines = Vec::new();
    let mut removed = false;
    for (name, key) in names {
        let Ok(copy) = std::fs::symlink_metadata(dir.join(&name)) else {
            continue;
        };
        if !copy.file_type().is_file() {
            lines.push(format!("left {name}: not a regular file"));
            continue;
        }
        let same = std::fs::symlink_metadata(dir.join(key)).is_ok_and(|k| {
            k.file_type().is_file() && k.dev() == copy.dev() && k.ino() == copy.ino()
        });
        if !same {
            lines.push(format!("left {name}: not the same file as {key}"));
        } else if std::fs::remove_file(dir.join(&name)).is_ok() {
            removed = true;
            lines.push(format!("removed {name}: a leftover copy of {key}"));
        } else {
            lines.push(format!("left {name}: it could not be removed"));
        }
    }
    if removed {
        let _ = entropa_ledger::durable::sync_dir(dir);
    }
    lines
}

/// Other platforms: no inode to compare, so nothing is removed or reported.
#[cfg(not(unix))]
pub fn sweep_key_copies(_dir: &Path) -> Vec<String> {
    Vec::new()
}

/// Create the optional or a missing key of one ledger (never overwrites an existing file).
pub fn keys_add(dir: &Path, ledger: Ledger) -> Res<()> {
    entropa_ledger::durable::create_dir_durably(dir)
        .map_err(|_| "cannot create the directory".to_string())?;
    write_new_key(&dir.join(ledger.file()))
}

/// One line per ledger that has a key: `<ledger> source=own|legacy_shared key_id=<id>` (the council line only when it has
/// its own key). Fails when two ledgers with OWN keys share a key, and (unless `allow_legacy`) when any ledger uses the
/// legacy shared key. No key material is ever printed.
pub fn keys_check(dir: &Path, allow_legacy: bool) -> Res<String> {
    let mut lines = Vec::new();
    let mut own_ids: Vec<(Ledger, String)> = Vec::new();
    let mut legacy = false;
    for l in Ledger::ALL {
        let Some((_, src, _)) = key_location(dir, l) else {
            continue;
        };
        if l == Ledger::Council && src == KeySource::LegacyShared {
            continue;
        }
        let (probe, _) = load_probe_for(dir, l)?;
        let id = entropa_approvals::key_id(&probe.pubkey_hex());
        let tag = match src {
            KeySource::Own => "own",
            KeySource::LegacyShared => "legacy_shared",
        };
        if src == KeySource::Own {
            if let Some((o, _)) = own_ids.iter().find(|(_, i)| *i == id) {
                return Err(format!("{} and {} share one key", o.name(), l.name()));
            }
            own_ids.push((l, id.clone()));
        } else {
            legacy = true;
        }
        lines.push(format!("{} source={tag} key_id={id}", l.name()));
    }
    let text = lines.join("\n");
    if legacy && !allow_legacy {
        return Err(format!(
            "{text}\nlegacy_shared key in use (migration needed, see docs/KEYS1-MIGRATION.md)"
        ));
    }
    Ok(text)
}

/// Create the AI-decision and evidence keys (mode 0600, distinct) and the ledger directory. The council key is optional
/// ([`keys_add`]).
pub fn init(dir: &Path) -> Res<()> {
    entropa_ledger::durable::create_dir_durably(dir)
        .map_err(|_| "cannot create the directory".to_string())?;
    if Ledger::ALL.iter().any(|l| dir.join(l.file()).exists()) || legacy_path(dir).exists() {
        return fail("already initialised");
    }
    write_new_key(&dir.join(Ledger::Decisions.file()))?;
    write_new_key(&dir.join(Ledger::Evidence.file()))?;
    entropa_ledger::durable::create_dir_durably(&dir.join("ledger"))
        .map_err(|_| "cannot create the store".to_string())?;
    Ok(())
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Why a write was refused: the request itself (its text is safe to show the caller), or the node (store, files, signer;
/// its text is for the operator only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteError {
    /// The request was refused.
    Request(String),
    /// The node failed (the store, a file, the signer).
    Node(String),
}

impl std::fmt::Display for WriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WriteError::Request(m) | WriteError::Node(m) => f.write_str(m),
        }
    }
}

/// Validate one request for `ledger`, append the signed event and a signed checkpoint, and say which side failed.
pub fn write_checked(
    dir: &Path,
    ledger: Ledger,
    signer: &dyn CheckpointSigner,
    request: &str,
) -> Result<Value, WriteError> {
    let pk = signer.pubkey_hex();
    let (fields, sub) = match ledger {
        Ledger::Decisions => (entropa_nodecore::decision_fields(request, &pk), "ledger"),
        Ledger::Evidence => (
            entropa_nodecore::evidence_event(request, &pk),
            "evidence-ledger",
        ),
        Ledger::Council => (
            entropa_nodecore::council_event(request, &pk),
            "council-ledger",
        ),
    };
    let fields = fields.map_err(|e| WriteError::Request(e.to_string()))?;
    append_fields(dir, sub, signer, &fields)
}

/// Validate one JSON request, append the signed event and a signed checkpoint; returns index, hash, size, root.
/// Like [`log`] with an explicit signer (the managed key in the cloud).
pub fn log_with(dir: &Path, signer: &dyn CheckpointSigner, request: &str) -> Res<Value> {
    write_checked(dir, Ledger::Decisions, signer, request).map_err(|e| e.to_string())
}

/// Validate one JSON request, append the signed event and a signed checkpoint; returns index, hash, size, root.
pub fn log(dir: &Path, request: &str) -> Res<Value> {
    log_with(dir, &*node_signer_for(dir, Ledger::Decisions)?, request)
}

/// Sign `fields`, append the event to the ledger in `dir/sub` and add a signed checkpoint.
fn append_fields(
    dir: &Path,
    sub: &str,
    signer: &dyn CheckpointSigner,
    fields: &EventFields,
) -> Result<Value, WriteError> {
    let r = entropa_nodecore::append(dir, sub, signer, fields).map_err(|e| match e {
        entropa_nodecore::NodeError::Invalid(m) => WriteError::Request(m),
        other => WriteError::Node(other.to_string()),
    })?;
    // a repair of a line a crash or a full disk cut off is said once, on stderr (the answer itself is unchanged)
    for line in &r.repairs {
        eprintln!("{line}");
    }
    // records a crashed writer left without a checkpoint were set aside before this append: say so, once each
    for line in &r.set_aside {
        eprintln!("{sub}: {line}");
    }
    Ok(json!({"index": r.index, "subject_hash": r.subject_hash, "size": r.size, "root": r.root}))
}

/// Validate one evidence request (JSON) and append it, signed, to the separate evidence ledger.
/// Like [`log_evidence`] with an explicit signer.
pub fn log_evidence_with(dir: &Path, signer: &dyn CheckpointSigner, request: &str) -> Res<Value> {
    write_checked(dir, Ledger::Evidence, signer, request).map_err(|e| e.to_string())
}

/// Validate one evidence request (JSON) and append it, signed, to the separate evidence ledger.
pub fn log_evidence(dir: &Path, request: &str) -> Res<Value> {
    log_evidence_with(dir, &*node_signer_for(dir, Ledger::Evidence)?, request)
}

/// Re-read every record and checkpoint and check every signature; returns an `OK records=N checkpoints=M` line.
pub fn verify(dir: &Path) -> Res<String> {
    verify_with(dir, &node_signer_for(dir, Ledger::Decisions)?.pubkey_hex())
}

/// Verify the AI-decision ledger under an explicit public key.
pub fn verify_with(dir: &Path, pubkey_hex: &str) -> Res<String> {
    verify_in(dir, "ledger", |k| k == Kind::PlatinumDecision, pubkey_hex)
}

/// Validate one council step (JSON) and append it, signed, to the separate council ledger.
/// Model fields are optional, but all five come together.
pub fn log_council_with(dir: &Path, signer: &dyn CheckpointSigner, request: &str) -> Res<Value> {
    write_checked(dir, Ledger::Council, signer, request).map_err(|e| e.to_string())
}

/// Like [`log_council_with`] with the node's own signer.
pub fn log_council(dir: &Path, request: &str) -> Res<Value> {
    log_council_with(dir, &*node_signer_for(dir, Ledger::Council)?, request)
}

/// Verify the council ledger.
pub fn verify_council(dir: &Path) -> Res<String> {
    verify_council_with(dir, &node_signer_for(dir, Ledger::Council)?.pubkey_hex())
}

/// Verify the council ledger under an explicit public key.
pub fn verify_council_with(dir: &Path, pubkey_hex: &str) -> Res<String> {
    verify_in(
        dir,
        "council-ledger",
        |k| k == Kind::CouncilStep,
        pubkey_hex,
    )
}

/// Export the council ledger as a public, data-minimal bundle (same shape as the other bundles).
pub fn export_council(dir: &Path) -> Res<Value> {
    export_in(dir, "council-ledger", Ledger::Council, verify_council(dir)?)
}

/// Verify the evidence ledger (kinds: pipeline run, control check, access, change, policy).
pub fn verify_evidence(dir: &Path) -> Res<String> {
    verify_evidence_with(dir, &node_signer_for(dir, Ledger::Evidence)?.pubkey_hex())
}

/// Verify the evidence ledger under an explicit public key.
pub fn verify_evidence_with(dir: &Path, pubkey_hex: &str) -> Res<String> {
    verify_in(dir, "evidence-ledger", Kind::is_evidence, pubkey_hex)
}

/// Export the evidence ledger as a public, data-minimal bundle: every record's codes, counts and hashes, the
/// signed checkpoints and the public key. The ledger is verified first; a failed verification is an error.
pub fn export_evidence(dir: &Path) -> Res<Value> {
    export_in(
        dir,
        "evidence-ledger",
        Ledger::Evidence,
        verify_evidence(dir)?,
    )
}

/// Export the AI-decision ledger the same way (codes, model metadata, hashes, plain English; no text).
pub fn export_decisions(dir: &Path) -> Res<Value> {
    export_in(dir, "ledger", Ledger::Decisions, verify(dir)?)
}

fn export_in(dir: &Path, sub: &str, ledger: Ledger, verified: String) -> Res<Value> {
    let pubkey = node_signer_for(dir, ledger)?.pubkey_hex();
    export_under(dir, sub, verified, &pubkey)
}

/// Export the AI-decision ledger under an explicit public key (verified under it first).
pub fn export_decisions_with(dir: &Path, pubkey_hex: &str) -> Res<Value> {
    export_under(dir, "ledger", verify_with(dir, pubkey_hex)?, pubkey_hex)
}

/// Export the evidence ledger under an explicit public key (verified under it first).
pub fn export_evidence_with(dir: &Path, pubkey_hex: &str) -> Res<Value> {
    export_under(
        dir,
        "evidence-ledger",
        verify_evidence_with(dir, pubkey_hex)?,
        pubkey_hex,
    )
}

/// Export the council ledger under an explicit public key (verified under it first).
pub fn export_council_with(dir: &Path, pubkey_hex: &str) -> Res<Value> {
    export_under(
        dir,
        "council-ledger",
        verify_council_with(dir, pubkey_hex)?,
        pubkey_hex,
    )
}

fn export_under(dir: &Path, sub: &str, verified: String, pubkey_hex: &str) -> Res<Value> {
    sync_witnesses_from_env(dir, sub)?;
    export_built(dir, sub, verified, pubkey_hex)
}

/// Send the ledger's latest checkpoint to the witnesses named in WITNESS_URLS (best effort: a witness being down never
/// blocks an export). It writes witness state into the ledger directory, so a server runs it under its writer.
pub fn sync_witnesses_from_env(dir: &Path, sub: &str) -> Res<()> {
    for r in sync_witnesses(dir, sub, &witness_urls_from_env()?) {
        if let Err(e) = r {
            eprintln!("witness sync ({sub}) failed: {e}");
        }
    }
    Ok(())
}

/// The witnesses named in WITNESS_URLS (comma-separated; unset means none).
pub fn witness_urls_from_env() -> Res<Vec<String>> {
    // read as raw bytes: a value that is not text is refused, never taken as "no witnesses"
    let raw_urls = std::env::var_os("WITNESS_URLS");
    Ok(
        match entropa_core::env_text::env_text("WITNESS_URLS", raw_urls.as_deref())? {
            Some(urls) => urls
                .split(',')
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty())
                .collect(),
            None => Vec::new(),
        },
    )
}

/// A copy of one ledger's files (never its lock), taken while the server's writer is held, so a long verification or
/// export reads a consistent ledger without holding the writer. The copy is removed when this is dropped.
pub struct Snapshot {
    root: PathBuf,
}

impl Snapshot {
    /// The node directory of the copy (the ledger is at the same `sub` below it).
    pub fn dir(&self) -> &Path {
        &self.root
    }
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// The files a ledger's directory can hold.
const LEDGER_FILES: [&str; 6] = [
    "records.log",
    "checkpoints.log",
    "witnesses.log",
    "ledger.id",
    "witness-state.json",
    witnesses::STATEMENTS_FILE,
];

/// Copy the files of the ledger `dir/sub` (not its lock file) into a fresh private directory under the system temp directory,
/// named with 128 random bits.
pub fn snapshot(dir: &Path, sub: &str) -> Res<Snapshot> {
    let mut id = [0u8; 16];
    getrandom::getrandom(&mut id).map_err(|_| "cannot take a snapshot".to_string())?;
    let root = std::env::temp_dir().join(format!("entropa-platinum-snapshot-{}", hex::encode(id)));
    snapshot_at(dir, sub, &root)
}

/// Create one directory that must not exist yet (an existing directory or a link there is refused), owner-only on Unix.
fn new_private_dir(path: &Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(path)
}

/// Copy one file into a new file that must not exist yet, owner-only on Unix.
fn copy_private(from: &Path, to: &Path) -> std::io::Result<()> {
    // opened first, so a file that is gone leaves no empty one in the copy
    let mut src = std::fs::File::open(from)?;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut out = o.open(to)?;
    std::io::copy(&mut src, &mut out)?;
    Ok(())
}

/// Copy one entry of a ledger's directory into `to`. Nothing is left out without a word: the copy would verify as a smaller ledger
/// than the one that is there.
fn copy_entry(
    path: &Path,
    name: &std::ffi::OsStr,
    kind: std::io::Result<std::fs::FileType>,
    to: &Path,
) -> Res<()> {
    let own = LEDGER_FILES.iter().find(|f| name == **f);
    let refused = |what: &str| match own {
        Some(f) => format!("cannot take a snapshot: {f} {what}"),
        None => {
            // the answer to a client does not repeat a name that is not ours; the debug form keeps it on one line, escaped
            eprintln!("cannot take a snapshot: {name:?} {what}");
            format!("cannot take a snapshot: an entry that {what}")
        }
    };
    // another writer's temporary file may go away at any time; a file of the ledger may not
    let gone = |e: &std::io::Error| own.is_none() && e.kind() == std::io::ErrorKind::NotFound;
    match kind {
        Err(e) if gone(&e) => Ok(()),
        Err(_) => Err(refused("cannot be read")),
        Ok(t) if t.is_dir() && own.is_none() => Ok(()),
        Ok(t) if !t.is_file() => Err(refused("is not a plain file")),
        Ok(_) if name == ".lock" => Ok(()),
        Ok(_) => match copy_private(path, &to.join(name)) {
            Err(e) if !gone(&e) => Err(refused("cannot be copied")),
            _ => Ok(()),
        },
    }
}

/// Like [`snapshot`], into the copy directory `root` (which [`snapshot`] chooses; tests name it). `root` must not exist: an
/// existing directory or a link there is refused and left alone. An entry of the ledger that is neither a plain file nor a folder, or
/// a folder with the name of a ledger file, is refused; other folders are not copied, and a file of another name that is gone before it
/// is copied is left out. The refusal names the ledger's own files only; the name of any other entry goes to stderr, escaped. The copy is private to the user (Unix) and removed when the
/// [`Snapshot`] is dropped, also when the copy fails part way.
#[doc(hidden)]
pub fn snapshot_at(dir: &Path, sub: &str, root: &Path) -> Res<Snapshot> {
    new_private_dir(root).map_err(|_| "cannot take a snapshot".to_string())?;
    // only now is the directory ours to remove
    let snap = Snapshot {
        root: root.to_path_buf(),
    };
    let from = dir.join(sub);
    if std::fs::symlink_metadata(&from).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return Ok(snap);
    }
    let to = snap.dir().join(sub);
    new_private_dir(&to).map_err(|_| "cannot take a snapshot".to_string())?;
    let entries = std::fs::read_dir(&from)
        .map_err(|_| format!("cannot take a snapshot: {sub} cannot be read"))?;
    for entry in entries {
        let entry = entry.map_err(|_| "cannot take a snapshot".to_string())?;
        copy_entry(&entry.path(), &entry.file_name(), entry.file_type(), &to)?;
    }
    Ok(snap)
}

#[cfg(test)]
mod copy_entry_tests {
    use super::*;

    /// Both ways a file can be gone: when its type is asked, and when it is opened.
    #[test]
    fn a_ledger_file_that_is_gone_is_an_error_and_a_file_of_another_name_is_left_out() {
        let mut id = [0u8; 16];
        getrandom::getrandom(&mut id).unwrap();
        // removed when dropped, as every copy is
        let t = Snapshot {
            root: std::env::temp_dir().join(format!("copy-entry-{}", hex::encode(id))),
        };
        let to = t.root.join("copy");
        new_private_dir(&t.root).unwrap();
        new_private_dir(&to).unwrap();
        std::fs::write(t.root.join("plain"), "").unwrap();
        let plain = || std::fs::symlink_metadata(t.root.join("plain")).map(|m| m.file_type());
        let gone = || Err(std::io::ErrorKind::NotFound.into());
        let copy = |name: &str, kind| copy_entry(&t.root.join(name), name.as_ref(), kind, &to);
        for f in LEDGER_FILES {
            let e = copy(f, plain()).unwrap_err();
            assert_eq!(e, format!("cannot take a snapshot: {f} cannot be copied"));
            let e = copy(f, gone()).unwrap_err();
            assert_eq!(e, format!("cannot take a snapshot: {f} cannot be read"));
        }
        assert_eq!(copy(".state.tmp-1", plain()), Ok(()));
        assert_eq!(copy(".state.tmp-1", gone()), Ok(()));
        assert_eq!(std::fs::read_dir(&to).unwrap().count(), 0, "a left-over");
    }
}

/// The export bundle of the ledger `dir/sub` (already verified as `verified`), without the witness sync. It only reads:
/// the ledger is opened read-only (no writer lock, so it works while a writer holds the store; a last line cut off by a
/// crash is refused, not repaired) and the kept witness statements are read; nothing is written. A statements file that cannot be
/// read is refused; the lines in it that are not statements are counted (`witnesses_skipped`).
pub fn export_built(dir: &Path, sub: &str, verified: String, pubkey_hex: &str) -> Res<Value> {
    let pubkey = pubkey_hex.to_string();
    let statements = read_statements(dir, sub)?;
    let store = if dir.join(sub).is_dir() {
        Some(FileStore::open_read_only(&dir.join(sub)).map_err(|e| format!("{e:?}"))?)
    } else {
        None
    };
    let mut records = Vec::new();
    for i in 0..store.as_ref().map_or(0, LedgerStore::len) {
        let store = store.as_ref().ok_or("missing record")?;
        let rec = store.record(i).ok_or("missing record")?;
        let (payload, _) = decode_record(&rec).map_err(|_| format!("record {i}: undecodable"))?;
        let ev = decode_event(&payload).map_err(|_| format!("record {i}: undecodable event"))?;
        let f = &ev.fields;
        let mut r = json!({
            "index": i, "ts": f.ts, "plain": plain_english(f), "kind": f.kind.as_str(), "label": f.label.as_str(),
            "record_hex": hex::encode(&rec), "payload": payload,
            "decision": f.decision.as_str(), "reason": f.reason.as_str(),
            "subject_hash": f.subject_hash, "leaf_hash": hex::encode(leaf_hash(&rec)),
            "key_id": f.key_id, "handle": f.handle.as_str(), "tenant": f.tenant.as_str(),
            "sig_prefix": ev.sig.chars().take(32).collect::<String>(), "sig_len": ev.sig.len(),
        });
        if let (Some(e), Some(m)) = (f.evidence.as_ref(), r.as_object_mut()) {
            m.insert("control".into(), json!(e.control.as_str()));
            m.insert("total".into(), json!(e.total));
            m.insert("passed".into(), json!(e.passed));
            m.insert("flagged".into(), json!(e.flagged));
        }
        if let (Some(a), Some(m)) = (f.agent.as_ref(), r.as_object_mut()) {
            m.insert("provider".into(), json!(a.provider.as_str()));
            m.insert("model_id".into(), json!(a.model_id));
            m.insert("input_tokens".into(), json!(a.input_tokens));
            m.insert("output_tokens".into(), json!(a.output_tokens));
            m.insert("cost_micro_usd".into(), json!(a.cost_micro_usd));
        }
        records.push(r);
    }
    let checkpoints: Vec<Value> = store
        .as_ref()
        .map(LedgerStore::checkpoints)
        .unwrap_or_default()
        .iter()
        .map(|c| {
            json!({"size": c.size, "root": hex::encode(c.root), "timestamp": c.timestamp,
            "signature": c.signature, "sig_prefix": c.signature.chars().take(32).collect::<String>()})
        })
        .collect();
    Ok(json!({
        "v": 1, "generated_at": now(), "algorithm": "ML-DSA-65", "synthetic": true,
        "pubkey": pubkey, "verified": verified,
        "records": records, "checkpoints": checkpoints, "witnesses": statements.shown,
        "witnesses_older": statements.older, "witnesses_skipped": statements.skipped,
        "witnesses_last_line_cut": statements.last_line_cut,
    }))
}

fn verify_in(dir: &Path, sub: &str, accept: fn(Kind) -> bool, pubkey: &str) -> Res<String> {
    entropa_nodecore::verify_ledger(dir, sub, accept, pubkey).map_err(|e| e.to_string())
}

#[cfg(test)]
mod key_file_private_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::key_file_private;

    /// Unix: owner-only (0600) is private; readable by group or others is not (the same 0o077 test as before).
    #[cfg(unix)]
    #[test]
    fn a_key_file_is_private_only_when_group_and_others_have_no_access() {
        use std::os::unix::fs::PermissionsExt;
        let p =
            std::env::temp_dir().join(format!("key-private-{}-{}", std::process::id(), line!()));
        std::fs::write(&p, b"x").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let private = key_file_private(&std::fs::metadata(&p).unwrap());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        let group_readable = key_file_private(&std::fs::metadata(&p).unwrap());
        let _ = std::fs::remove_file(&p);
        assert!(private);
        assert!(!group_readable);
    }

    /// Off Unix there is no owner-only check yet: no key file is accepted (fail closed). Runs on a Windows runner.
    #[cfg(not(unix))]
    #[test]
    fn no_key_file_is_accepted_off_unix() {
        let m = std::fs::metadata(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
        assert!(!key_file_private(&m));
    }
}
