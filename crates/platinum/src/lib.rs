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
use entropa_ledger::{
    decode_any, plain_english, plain_v2, AnyEvent, BodyV2, EventFields, EventV2, FileStore, Kind,
    LedgerKind, LedgerStore, OwnerRules,
};
use entropa_nodecore::Waits;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub mod lease;
pub mod lease_gcs;
mod owner;
pub use owner::{no_lease, run as owner_command};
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

pub use entropa_nodecore::node_files::sweep_key_copies;

/// Create the optional or a missing key of one ledger (never overwrites an existing file).
pub fn keys_add(dir: &Path, ledger: Ledger) -> Res<()> {
    entropa_ledger::durable::create_dir_durably(dir)
        .map_err(|_| "cannot create the directory".to_string())?;
    write_new_key(&dir.join(ledger.file()))
}

/// After [`keys_add`]: what to say when the ledger that key is for was begun under another one. Nothing can be appended to it with the
/// new key, because the last checkpoint there is not signed with it.
pub fn keys_add_note(dir: &Path, ledger: Ledger) -> Option<String> {
    use entropa_ledger::{FileStore, LedgerStore};
    let sub = match ledger {
        Ledger::Decisions => "ledger",
        Ledger::Evidence => "evidence-ledger",
        Ledger::Council => "council-ledger",
    };
    let store = FileStore::open_if_there(&dir.join(sub)).ok()??;
    let pubkey = load_probe_for(dir, ledger).ok()?.0.pubkey_hex();
    store.last_checkpoint_is_of(&pubkey).err()?;
    Some(format!(
        "note: {sub} holds {} records under another key; nothing more can be added to it with this one. Begin the ledger of this key \
         in a new directory and keep the old one for reading (docs/KEYS1-MIGRATION.md)",
        store.len()
    ))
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
/// ([`keys_add`]). Refuses to run twice, and where files of a node lie without their keys. When it fails, the keys it made are gone.
pub fn init(dir: &Path) -> Res<()> {
    if Ledger::ALL.iter().any(|l| dir.join(l.file()).exists()) || legacy_path(dir).exists() {
        return fail("already initialised");
    }
    if let Some(what) = entropa_nodecore::node_files::node_without_key(dir) {
        return fail(what);
    }
    entropa_ledger::durable::create_dir_durably(dir)
        .map_err(|_| "cannot create the directory".to_string())?;
    let keys = [Ledger::Decisions, Ledger::Evidence].map(|l| dir.join(l.file()));
    // only a key this call made is taken back: `write_new_key` never writes over a file, and leaves nothing when it fails
    let take_back = |made: &[PathBuf], e| {
        for k in made {
            let _ = std::fs::remove_file(k);
        }
        Err(e)
    };
    for (i, k) in keys.iter().enumerate() {
        if let Err(e) = write_new_key(k) {
            return take_back(&keys[..i], e);
        }
    }
    match entropa_ledger::durable::create_dir_durably(&dir.join("ledger")) {
        Ok(_) => Ok(()),
        Err(_) => take_back(&keys, "cannot create the store".to_string()),
    }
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
    write_checked_waiting(dir, ledger, signer, request, &mut Waits::never())
}

/// [`write_checked`] for a caller that waits when another program holds the ledger's lock.
pub fn write_checked_waiting(
    dir: &Path,
    ledger: Ledger,
    signer: &dyn CheckpointSigner,
    request: &str,
    waits: &mut Waits<'_>,
) -> Result<Value, WriteError> {
    let pk = signer.pubkey_hex();
    type Make = fn(&str, &str) -> Result<EventFields, entropa_nodecore::NodeError>;
    let (event, sub, holds): (Make, _, fn(Kind) -> bool) = match ledger {
        // the ledger says at every request which version its records are
        Ledger::Decisions => {
            let r = entropa_nodecore::append_decision_waiting(
                dir,
                "ledger",
                signer,
                request,
                is_decision,
                waits,
            );
            return written("ledger", r);
        }
        Ledger::Evidence => (
            entropa_nodecore::evidence_event,
            "evidence-ledger",
            Kind::is_evidence,
        ),
        Ledger::Council => (
            entropa_nodecore::council_event,
            "council-ledger",
            is_council_step,
        ),
    };
    // every refusal of the request itself is the request's, whatever its kind
    event(request, &pk).map_err(|e| WriteError::Request(e.to_string()))?;
    let make = || event(request, &pk);
    let r = entropa_nodecore::append_of_waiting(dir, sub, signer, &make, holds, waits);
    written(sub, r)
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

/// The answer to a request whose record went into the ledger `sub`, or whose side it was that it did not.
fn written(
    sub: &str,
    r: Result<entropa_nodecore::Receipt, entropa_nodecore::NodeError>,
) -> Result<Value, WriteError> {
    let r = r.map_err(|e| match e {
        entropa_nodecore::NodeError::Invalid(m) => WriteError::Request(owner::in_our_words(&m)),
        other => WriteError::Node(owner::in_our_words(&other.to_string())),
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
    verify_in(dir, "ledger", is_decision, pubkey_hex)
}

/// [`verify_with`], and for a ledger of version 2 records the line that says its names and whose words they are.
pub fn verify_with_names(dir: &Path, pubkey_hex: &str) -> Res<(String, Option<String>)> {
    let (line, store) = entropa_nodecore::open_verified(dir, "ledger", is_decision, pubkey_hex)
        .map_err(owner::error_text)?;
    say_newer(store.as_ref());
    let names = match &store {
        Some(s) => owner::names_of(s, pubkey_hex)?,
        None => None,
    };
    Ok((line, names))
}

fn is_decision(k: Kind) -> bool {
    k == Kind::PlatinumDecision
}

fn is_council_step(k: Kind) -> bool {
    k == Kind::CouncilStep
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
    verify_in(dir, "council-ledger", is_council_step, pubkey_hex)
}

/// Export the council ledger as a public, data-minimal bundle (same shape as the other bundles).
pub fn export_council(dir: &Path) -> Res<Value> {
    export_council_with(dir, &node_signer_for(dir, Ledger::Council)?.pubkey_hex())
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
    export_evidence_with(dir, &node_signer_for(dir, Ledger::Evidence)?.pubkey_hex())
}

/// Export the AI-decision ledger the same way (codes, model metadata, hashes, plain English; no text).
pub fn export_decisions(dir: &Path) -> Res<Value> {
    export_decisions_with(dir, &node_signer_for(dir, Ledger::Decisions)?.pubkey_hex())
}

/// Export the AI-decision ledger under an explicit public key (verified under it first).
pub fn export_decisions_with(dir: &Path, pubkey_hex: &str) -> Res<Value> {
    export_under(dir, "ledger", is_decision, pubkey_hex)
}

/// Export the evidence ledger under an explicit public key (verified under it first).
pub fn export_evidence_with(dir: &Path, pubkey_hex: &str) -> Res<Value> {
    export_under(dir, "evidence-ledger", Kind::is_evidence, pubkey_hex)
}

/// Export the council ledger under an explicit public key (verified under it first).
pub fn export_council_with(dir: &Path, pubkey_hex: &str) -> Res<Value> {
    export_under(dir, "council-ledger", is_council_step, pubkey_hex)
}

/// The bundle's verdict, its records and its checkpoints are of one opening, also while a writer appends. The kept witness
/// statements are read before it, so none of them is about a longer ledger than the one shown.
fn export_under(dir: &Path, sub: &str, accept: fn(Kind) -> bool, pubkey_hex: &str) -> Res<Value> {
    // witnesses are asked about a ledger only after it has verified
    if !witness_urls_from_env().is_ok_and(|urls| urls.is_empty()) {
        verify_in(dir, sub, accept, pubkey_hex)?;
        sync_witnesses_from_env(dir, sub)?;
    }
    let statements = witnesses::read_all_statements(dir, sub);
    let (verified, store) =
        entropa_nodecore::open_verified(dir, sub, accept, pubkey_hex).map_err(owner::error_text)?;
    say_newer(store.as_ref());
    bundle(
        store.as_ref(),
        &dir.join(sub),
        verified,
        statements?,
        pubkey_hex,
    )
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
fn copy_private(from: &Path, to: &Path, most: Option<u64>) -> std::io::Result<()> {
    use std::io::Read;
    // opened first, so a file that is gone leaves no empty one in the copy
    let src = std::fs::File::open(from)?;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut out = o.open(to)?;
    let copied = std::io::copy(&mut src.take(most.unwrap_or(u64::MAX)), &mut out)?;
    // a file that got shorter since it was measured is another one
    if most.is_some_and(|n| n != copied) {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

#[cfg(test)]
fn copy_entry(
    path: &Path,
    name: &std::ffi::OsStr,
    kind: std::io::Result<std::fs::FileType>,
    to: &Path,
) -> Res<()> {
    copy_entry_first(path, name, kind, to, None)
}

/// Copy one entry of a ledger's directory into `to`, no more than its first `most` bytes. Nothing is left out without a word: the copy would verify as a smaller ledger
/// than the one that is there.
fn copy_entry_first(
    path: &Path,
    name: &std::ffi::OsStr,
    kind: std::io::Result<std::fs::FileType>,
    to: &Path,
    most: Option<u64>,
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
        Ok(_) => {
            let copied = copy_private(path, &to.join(name), most);
            #[cfg(test)]
            if own.is_some() {
                snapshot_moment_tests::copied();
            }
            match copied {
                Err(e) if !gone(&e) => Err(refused("cannot be copied")),
                _ => Ok(()),
            }
        }
    }
}

/// Whether the last line of a copied file is cut.
fn ends_cut(copy: &Path) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let mut last = *b"\n";
    std::fs::File::open(copy)
        .and_then(|mut f| {
            f.seek(SeekFrom::End(-1))?;
            f.read_exact(&mut last)
        })
        .is_ok_and(|()| last != *b"\n")
}

/// How often a copy asks for a moment at which both files can be copied; the writer of this server is held meanwhile.
const MOMENT_TRIES: u32 = 20;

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
    // every other file first: what a witness says in one of them is then never about more records than the copy holds
    let two = ["records.log", "checkpoints.log"];
    for entry in entries {
        let entry = entry.map_err(|_| "cannot take a snapshot".to_string())?;
        let name = entry.file_name();
        if !two.iter().any(|f| name == *f) {
            copy_entry_first(&entry.path(), &name, entry.file_type(), &to, None)?;
        }
    }
    // another program may be writing: both files as they were at one moment. Without such a moment (a checkpoint line that stays cut) they
    // are copied as they are, and the copy is judged like that
    let moment = FileStore::moment(&from, MOMENT_TRIES);
    #[cfg(test)]
    if matches!(moment, Ok(None)) {
        snapshot_moment_tests::copied();
    } else {
        snapshot_moment_tests::measured();
    }
    for (i, f) in two.iter().enumerate() {
        let path = from.join(f);
        let kind = std::fs::symlink_metadata(&path).map(|m| m.file_type());
        let gone = kind
            .as_ref()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
        // a ledger that has just begun
        if gone && matches!(moment, Ok(Some(m)) if m[i] == 0) {
            continue;
        }
        // a length that could not be asked is not zero: no copy, also when the file can be read by now
        if moment.is_err() && kind.as_ref().is_ok_and(|k| k.is_file()) {
            return Err(format!("cannot take a snapshot: {f} cannot be measured"));
        }
        let most = moment.as_ref().ok().and_then(|m| m.map(|m| m[i]));
        copy_entry_first(&path, f.as_ref(), kind, &to, most)?;
    }
    if matches!(moment, Ok(None)) && !ends_cut(&to.join("checkpoints.log")) {
        return Err("cannot take a snapshot: checkpoints.log is being written".into());
    }
    Ok(snap)
}

#[cfg(test)]
mod snapshot_moment_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use std::cell::RefCell;

    type Step = Box<dyn FnOnce()>;
    thread_local! {
        static STEP: RefCell<Option<Step>> = const { RefCell::new(None) };
        static MEASURED: RefCell<Option<Step>> = const { RefCell::new(None) };
    }
    /// What another program does when a copy made by this thread has measured the files and copied none.
    pub(super) fn measured() {
        let step = MEASURED.with(|s| s.borrow_mut().take());
        if let Some(step) = step {
            step();
        }
    }
    /// What another program does when a copy made by this thread has the first of the ledger's files.
    pub(super) fn copied() {
        let step = STEP.with(|s| s.borrow_mut().take());
        if let Some(step) = step {
            step();
        }
    }

    /// What was added since the files were measured is in no copy, whichever file is copied first, and a file that got shorter is refused.
    #[test]
    fn a_copy_holds_what_was_measured_and_no_more() {
        let mut id = [0u8; 16];
        getrandom::getrandom(&mut id).unwrap();
        // removed when dropped, as every copy is
        let t = Snapshot {
            root: std::env::temp_dir().join(format!("measured-{}", hex::encode(id))),
        };
        new_private_dir(&t.root).unwrap();
        let ledger = t.root.join("ledger");
        new_private_dir(&ledger).unwrap();
        const FILES: [&str; 2] = ["records.log", "checkpoints.log"];
        let hold = |at: &Path, texts: [&str; 2]| {
            for (f, text) in FILES.iter().zip(texts) {
                std::fs::write(at.join(f), text).unwrap();
            }
        };
        let copy = |name: &str, then: [&'static str; 2]| {
            hold(&ledger, ["1\n2\n3\n", "1\n2\n"]);
            let at = ledger.clone();
            MEASURED.with(|s| *s.borrow_mut() = Some(Box::new(move || hold(&at, then))));
            snapshot_at(&t.root, "ledger", &t.root.join(name))
        };
        let snap = copy("grown", ["1\n2\n3\n4\n", "1\n2\n3\n"]).unwrap();
        let held =
            FILES.map(|f| std::fs::read_to_string(snap.dir().join("ledger").join(f)).unwrap());
        assert_eq!(held, ["1\n2\n3\n", "1\n2\n"]);
        for (f, then) in [
            ("records.log", ["1\n2\n", "1\n2\n"]),
            ("checkpoints.log", ["1\n2\n3\n", "1\n"]),
        ] {
            let e = copy(f, then).map(|_| ()).unwrap_err();
            assert_eq!(e, format!("cannot take a snapshot: {f} cannot be copied"));
        }
    }

    /// A witness signs a longer ledger just after the files were measured: the copy has no statement about records it does not hold.
    #[test]
    fn a_copy_has_no_statement_that_came_after_its_records() {
        let mut id = [0u8; 16];
        getrandom::getrandom(&mut id).unwrap();
        // removed when dropped, as every copy is
        let t = Snapshot {
            root: std::env::temp_dir().join(format!("statements-{}", hex::encode(id))),
        };
        new_private_dir(&t.root).unwrap();
        let ledger = t.root.join("ledger");
        new_private_dir(&ledger).unwrap();
        for f in [
            "records.log",
            "checkpoints.log",
            "witnesses.log",
            "kept.json",
        ] {
            std::fs::write(ledger.join(f), "1\n").unwrap();
        }
        let at = ledger.clone();
        MEASURED.with(|s| {
            *s.borrow_mut() = Some(Box::new(move || {
                for f in [
                    "records.log",
                    "checkpoints.log",
                    "witnesses.log",
                    "kept.json",
                ] {
                    std::fs::write(at.join(f), "1\n2\n").unwrap();
                }
            }));
        });
        let snap = snapshot_at(&t.root, "ledger", &t.root.join("copy")).unwrap();
        for f in [
            "records.log",
            "checkpoints.log",
            "witnesses.log",
            "kept.json",
        ] {
            let text = std::fs::read_to_string(snap.dir().join("ledger").join(f)).unwrap();
            assert_eq!(text, "1\n", "{f}");
        }
    }

    /// Files whose length cannot be asked are not empty ones, also when they can be read a moment later.
    #[cfg(unix)]
    #[test]
    fn a_copy_of_files_that_could_not_be_measured_is_not_an_empty_ledger() {
        let mut id = [0u8; 16];
        getrandom::getrandom(&mut id).unwrap();
        // removed when dropped, as every copy is
        let t = Snapshot {
            root: std::env::temp_dir().join(format!("no-length-{}", hex::encode(id))),
        };
        new_private_dir(&t.root).unwrap();
        let ledger = t.root.join("ledger");
        new_private_dir(&ledger).unwrap();
        let names = [ledger.join("records.log"), ledger.join("checkpoints.log")];
        for at in &names {
            #[cfg(unix)]
            std::os::unix::fs::symlink(at, at).unwrap();
        }
        MEASURED.with(|s| {
            *s.borrow_mut() = Some(Box::new(move || {
                for at in &names {
                    std::fs::remove_file(at).unwrap();
                    std::fs::write(at, "1\n").unwrap();
                }
            }));
        });
        let e = snapshot_at(&t.root, "ledger", &t.root.join("copy")).map(|_| ());
        MEASURED.with(|s| s.borrow_mut().take());
        let e = e.unwrap_err();
        assert_eq!(e, "cannot take a snapshot: records.log cannot be measured");
    }

    /// No moment was found because a checkpoint line stayed cut. When it is whole as soon as the files are copied, nothing says that the
    /// two copies belong together: no copy. One that is still cut is copied, and refused by whoever reads it.
    #[test]
    fn without_a_moment_only_a_copy_with_the_cut_line_is_made() {
        let mut id = [0u8; 16];
        getrandom::getrandom(&mut id).unwrap();
        // removed when dropped, as every copy is
        let t = Snapshot {
            root: std::env::temp_dir().join(format!("no-moment-{}", hex::encode(id))),
        };
        new_private_dir(&t.root).unwrap();
        let ledger = t.root.join("ledger");
        new_private_dir(&ledger).unwrap();
        let checkpoints = ledger.join("checkpoints.log");
        std::fs::write(ledger.join("records.log"), "one\ntwo\n").unwrap();
        std::fs::write(&checkpoints, "one\ntw").unwrap();
        let copy = |name: &str| snapshot_at(&t.root, "ledger", &t.root.join(name));
        let kept = copy("cut").unwrap().dir().join("ledger/checkpoints.log");
        assert_eq!(std::fs::read(kept).ok(), None, "removed with its copy");
        let at = checkpoints.clone();
        STEP.with(|s| {
            *s.borrow_mut() = Some(Box::new(move || {
                std::fs::write(at, "one\ntwo\n").unwrap();
            }));
        });
        let e = copy("whole").map(|_| ()).unwrap_err();
        assert_eq!(
            e,
            "cannot take a snapshot: checkpoints.log is being written"
        );
        assert!(!t.root.join("whole").exists());
    }

    /// The copy holds both files as they were at one moment, in whichever order they are copied: two records that always wait are two
    /// in the copy too. Lines stand for records and checkpoints here; nothing of them is read.
    #[test]
    fn a_copy_shows_both_files_as_they_were_at_one_moment() {
        let mut id = [0u8; 16];
        getrandom::getrandom(&mut id).unwrap();
        // removed when dropped, as every copy is
        let t = Snapshot {
            root: std::env::temp_dir().join(format!("one-moment-{}", hex::encode(id))),
        };
        new_private_dir(&t.root).unwrap();
        let ledger = t.root.join("ledger");
        new_private_dir(&ledger).unwrap();
        let hold = |ledger: &Path, checkpoints: usize, waiting: usize| {
            let lines = |n: usize| (0..n).map(|i| format!("line {i}\n")).collect::<String>();
            std::fs::write(ledger.join("records.log"), lines(checkpoints + waiting)).unwrap();
            std::fs::write(ledger.join("checkpoints.log"), lines(checkpoints)).unwrap();
        };
        for (waiting, steps) in [(2, 1), (2, 2), (1, 1), (0, 3)] {
            hold(&ledger, 5, waiting);
            let at = ledger.clone();
            STEP.with(|s| {
                *s.borrow_mut() = Some(Box::new(move || hold(&at, 5 + steps, waiting)));
            });
            let root = t.root.join(format!("copy-{waiting}-{steps}"));
            let snap = snapshot_at(&t.root, "ledger", &root).unwrap();
            let lines = |f: &str| {
                let text = std::fs::read_to_string(snap.dir().join("ledger").join(f)).unwrap();
                text.lines().count()
            };
            let (records, checkpoints) = (lines("records.log"), lines("checkpoints.log"));
            assert_eq!(records - checkpoints, waiting, "{records} {checkpoints}");
        }
    }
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
/// read is refused; the lines in it that are not statements are counted (`witnesses_skipped`). The ledger is opened again here, so
/// `dir` must be one that nobody writes to since it was verified, such as a [`Snapshot`].
pub fn export_built(dir: &Path, sub: &str, verified: String, pubkey_hex: &str) -> Res<Value> {
    let statements = witnesses::read_all_statements(dir, sub)?;
    let store = FileStore::open_if_there(&dir.join(sub)).map_err(|e| format!("{e:?}"))?;
    bundle(
        store.as_ref(),
        &dir.join(sub),
        verified,
        statements,
        pubkey_hex,
    )
}

/// The bundle of an open store that was verified as `verified` (no store: a ledger not started yet). Refused when a witness
/// signed another root than the ledger has at that size; lines there that prove nothing about it are counted
/// (`witnesses_not_for_this_ledger`).
fn bundle(
    store: Option<&FileStore>,
    ledger: &Path,
    verified: String,
    statements: witnesses::Statements,
    pubkey_hex: &str,
) -> Res<Value> {
    let not_for_this = store.map_or(Ok(0), |s| statements.hold_against(s, ledger, pubkey_hex))?;
    let statements = statements.newest();
    let mut records = Vec::new();
    // read whole first: a record also says whether a later one changes a name or word it holds
    let mut events = Vec::new();
    for i in 0..store.map_or(0, LedgerStore::len) {
        let store = store.ok_or("missing record")?;
        let rec = store.record(i).ok_or("missing record")?;
        let (payload, _) = decode_record(&rec).map_err(|_| format!("record {i}: undecodable"))?;
        let ev = decode_any(&payload).map_err(|_| format!("record {i}: undecodable event"))?;
        events.push((rec, payload, ev));
    }
    let owned = events
        .iter()
        .any(|(_, _, ev)| matches!(ev, AnyEvent::V2(_)));
    let mut rules = OwnerRules::new(Some(LedgerKind::Decisions));
    if owned {
        for (i, (_, _, ev)) in events.iter().enumerate() {
            rules.next(ev).map_err(|why| format!("record {i}: {why}"))?;
        }
    }
    let mut counts = OwnerCounts::default();
    for (i, (rec, payload, ev)) in events.into_iter().enumerate() {
        let ev = match ev {
            AnyEvent::V1(ev) => ev,
            AnyEvent::V2(ev) => {
                counts.add(&ev);
                records.push(record_v2(i, &rec, payload, &ev, &rules));
                continue;
            }
        };
        counts.version_1 += 1;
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
        .map(LedgerStore::checkpoints)
        .unwrap_or_default()
        .iter()
        .map(|c| {
            json!({"size": c.size, "root": hex::encode(c.root), "timestamp": c.timestamp,
            "signature": c.signature, "sig_prefix": c.signature.chars().take(32).collect::<String>()})
        })
        .collect();
    // version 2 of the bundle: `synthetic` is no longer one word, so a reader of version 1 must not take it for one
    let (v, synthetic) = if owned {
        (2, counts.json())
    } else {
        (1, json!(true))
    };
    let mut shown = json!({
        "v": v, "generated_at": now(), "algorithm": "ML-DSA-65", "synthetic": synthetic,
        "pubkey": pubkey_hex, "verified": verified,
        "records": records, "checkpoints": checkpoints, "witnesses": statements.shown,
        "witnesses_older": statements.older, "witnesses_skipped": statements.skipped,
        "witnesses_last_line_cut": statements.last_line_cut,
        "witnesses_not_for_this_ledger": not_for_this,
    });
    if store.is_some_and(FileStore::newer_records) {
        shown["newer_records"] = json!(true);
    }
    Ok(shown)
}

/// How many decisions of a ledger the key holder marks as made-up data, how many not, and how many are of version 1, which does not
/// say.
#[derive(Default)]
struct OwnerCounts {
    marked: usize,
    not_marked: usize,
    version_1: usize,
}
impl OwnerCounts {
    fn add(&mut self, ev: &EventV2) {
        match &ev.body {
            BodyV2::Decision(d) if d.whose.synthetic => self.marked += 1,
            BodyV2::Decision(_) => self.not_marked += 1,
            _ => {}
        }
    }
    fn json(&self) -> Value {
        json!({"marked_synthetic": self.marked, "not_marked": self.not_marked, "version_1": self.version_1})
    }
}

/// A version 2 record in the bundle: the fields of a version 1 one, null where the owner set nothing or the record has none, and what
/// the key holder says of the names and own words in it.
fn record_v2(i: usize, rec: &[u8], payload: String, ev: &EventV2, rules: &OwnerRules) -> Value {
    let own: Vec<Value> = rules
        .own_texts(i, ev)
        .into_iter()
        .map(|t| json!({"word": t.word, "text": t.text, "changed_later": t.changed_later}))
        .collect();
    let mut r = json!({
        "index": i, "v": 2, "ts": ev.ts, "plain": plain_v2(ev), "kind": ev.kind(), "label": null,
        "record_hex": hex::encode(rec), "payload": payload,
        "decision": null, "reason": null, "subject_hash": null, "leaf_hash": hex::encode(leaf_hash(rec)),
        "key_id": ev.key_id, "handle": null, "tenant": null, "marked_synthetic": null,
        "sig_prefix": ev.sig.chars().take(32).collect::<String>(), "sig_len": ev.sig.len(),
        "own_words_not_checked": own,
    });
    if let Some((n, _)) = rules.names_at(i) {
        r["handle"] = json!(n.handle);
        r["tenant"] = json!(n.tenant);
        r["marked_synthetic"] = json!(n.synthetic);
        let [tenant, handle, mark] = rules.names_changed_after(i);
        r["names_changed_later"] =
            json!({"tenant": tenant, "handle": handle, "marked_synthetic": mark});
    }
    if let BodyV2::Decision(d) = &ev.body {
        r["label"] = json!(d.label);
        r["decision"] = json!(d.decision.as_str());
        r["reason"] = json!(d.reason);
        r["subject_hash"] = json!(d.subject_hash);
        r["provider"] = json!(d.agent.provider);
        r["model_id"] = json!(d.agent.model_id);
        r["input_tokens"] = json!(d.agent.input_tokens);
        r["output_tokens"] = json!(d.agent.output_tokens);
        r["cost_micro_usd"] = json!(d.agent.cost_micro_usd);
    }
    r
}

fn verify_in(dir: &Path, sub: &str, accept: fn(Kind) -> bool, pubkey: &str) -> Res<String> {
    let (line, store) =
        entropa_nodecore::open_verified(dir, sub, accept, pubkey).map_err(owner::error_text)?;
    say_newer(store.as_ref());
    Ok(line)
}

/// What is said when an answer is about the sealed part of a ledger that is being written.
const NEWER: &str =
    "newer records are being written: this is about the records that the newest checkpoint covers";
fn say_newer(store: Option<&FileStore>) {
    if store.is_some_and(FileStore::newer_records) {
        eprintln!("{NEWER}");
    }
}

/// What the server answers from its copy `dir` of a ledger that another program goes on writing, when the copies before it (`looks`) show
/// that its sealed part is an answer; None when it is not.
pub(crate) fn sealed_answer(
    dir: &Path,
    sub: &str,
    pubkey_hex: &str,
    export: bool,
    looks: &mut entropa_nodecore::Looks,
) -> Res<Option<String>> {
    let accept = match sub {
        "ledger" => is_decision as fn(Kind) -> bool,
        "evidence-ledger" => Kind::is_evidence,
        _ => is_council_step,
    };
    let Some((line, store)) = entropa_nodecore::open_sealed(dir, sub, accept, pubkey_hex, looks)
        .map_err(owner::error_text)?
    else {
        return Ok(None);
    };
    if !export {
        return Ok(Some(format!("{line}\n{NEWER}")));
    }
    let statements = witnesses::read_all_statements(dir, sub)?;
    let v = bundle(Some(&store), &dir.join(sub), line, statements, pubkey_hex)?;
    Ok(Some(v.to_string()))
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
