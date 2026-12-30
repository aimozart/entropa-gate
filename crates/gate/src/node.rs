//! Hash-only records, offline verification and status, on the client's own ledger (`<dir>/ledger`). The request schema is the one of
//! `entropa-platinum log` (closed codes, text fields hashed and dropped), so a ledger written here verifies with that tool and the other way round.
use crate::keys::load;
use crate::{GateError, Res};
use entropa_ledger::{FileStore, Kind, LedgerError, LedgerStore};
use entropa_nodecore::{append_v2_of, decision_fields, open_verified, NodeError, StoreStage};
use std::path::Path;

/// The largest request `record` reads (bytes).
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;

/// What `record` returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// Position in the ledger.
    pub index: u64,
    /// Hash of the subject (never the text).
    pub subject_hash: String,
    /// Ledger size after the append.
    pub size: u64,
    /// Merkle root after the append (hex).
    pub root: String,
}

impl Receipt {
    /// The receipt as one line of JSON.
    pub fn to_json(&self) -> String {
        serde_json::json!({"index": self.index, "subject_hash": self.subject_hash, "size": self.size, "root": self.root}).to_string()
    }
}

/// What `status` returns (no key material).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// Number of records.
    pub records: u64,
    /// Number of checkpoints.
    pub checkpoints: u64,
    /// The public key (hex), safe to share.
    pub pubkey: String,
    /// The short key id.
    pub key_id: String,
}

fn invalid<T>(m: &str) -> Res<T> {
    Err(GateError::Invalid(m.to_string()))
}
fn map(e: NodeError) -> GateError {
    match e {
        NodeError::Invalid(m) => GateError::Invalid(m),
        NodeError::Io(m) => GateError::Io(m),
        NodeError::Verify(m) => GateError::Verify(m),
        NodeError::Store(StoreStage::Open, _) => GateError::Io("the ledger does not open".into()),
        NodeError::Store(StoreStage::Append, _) => GateError::Io("cannot append".into()),
        NodeError::Store(StoreStage::Checkpoint, _) => {
            GateError::Io("cannot write the checkpoint".into())
        }
    }
}

/// Append one hash-only record (one JSON request) with a signed checkpoint.
pub fn record(dir: &Path, request: &str) -> Res<Receipt> {
    if request.len() > MAX_REQUEST_BYTES {
        return invalid("request: too large");
    }
    let probe = load(dir)?;
    let fields = decision_fields(request, &probe.pubkey_hex()).map_err(map)?;
    let r = append_v2_of(dir, "ledger", &probe, &fields, |k| {
        k == Kind::PlatinumDecision
    })
    .map_err(map)?;
    // records a crashed writer left without a checkpoint were set aside before this append: say so, once each
    for line in &r.set_aside {
        eprintln!("ledger: {line}");
    }
    Ok(Receipt {
        index: r.index,
        subject_hash: r.subject_hash,
        size: r.size,
        root: r.root,
    })
}

/// Re-read every record and checkpoint and check every signature; returns an `OK records=N checkpoints=M` line.
pub fn verify(dir: &Path) -> Res<String> {
    verified(dir).map(|(line, _)| line)
}

/// [`verify`], and the store the line is about (`None` only while there is no ledger yet).
pub(crate) fn verified(dir: &Path) -> Res<(String, Option<FileStore>)> {
    let pubkey = load(dir)?.pubkey_hex();
    open_verified(dir, "ledger", |k| k == Kind::PlatinumDecision, &pubkey).map_err(|e| match e {
        NodeError::Store(StoreStage::Open, _) => {
            GateError::Verify("the ledger does not match its checkpoints or is malformed".into())
        }
        other => map(other),
    })
}

/// The fingerprint of the node's log key, the key its ledger is checked against: the first 16 hex digits of BLAKE3 over the
/// public key (the same `key_id` that `status` prints).
pub fn key_id(dir: &Path) -> Res<String> {
    Ok(entropa_approvals::key_id(&load(dir)?.pubkey_hex()))
}

/// The ledger `dir/ledger` opened for reading only (no writer lock, nothing written): `None` only while there is no ledger yet.
/// A ledger that does not open is refused with the store's own reason (a closed text, never a path); a last line cut off
/// by a crash is refused, not repaired (only a writer repairs it).
pub(crate) fn read_ledger(dir: &Path) -> Res<Option<FileStore>> {
    FileStore::open_if_there(&dir.join("ledger")).map_err(|e| {
        let reason = match &e {
            LedgerError::Invalid(m)
            | LedgerError::Limit(m)
            | LedgerError::Io(m)
            | LedgerError::Corrupt(m)
            | LedgerError::Sign(m)
            | LedgerError::Verify(m) => m.as_str(),
            LedgerError::NotImplemented => "not implemented",
        };
        GateError::Io(format!("the ledger does not open: {reason}"))
    })
}

/// Counts and the public key. Reads only: it answers while a writer holds the ledger.
pub fn status(dir: &Path) -> Res<Status> {
    let probe = load(dir)?;
    let store = read_ledger(dir)?;
    let pubkey = probe.pubkey_hex();
    Ok(Status {
        records: store.as_ref().map_or(0, |s| s.len() as u64),
        checkpoints: store.as_ref().map_or(0, |s| s.checkpoints().len() as u64),
        key_id: entropa_approvals::key_id(&pubkey),
        pubkey,
    })
}
