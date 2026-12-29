//! The witness: verify, check consistency, sign, swap, release.

use crate::decode::decode_request;
use crate::statement::{digest_for, log_id_for, statement_json};
use crate::{
    LogConfig, State, StateStore, StatementFields, StatementLedger, StoreError, WitnessError,
    NO_PREVIOUS_ROOT,
};
use entropa_core::anchor::AnyCheckpoint;
use entropa_core::merkle::verify_consistency;
use entropa_core::transparency_log::Checkpoint;
use entropa_core::CheckpointSigner;
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

/// The witness: configured logs, a state store and a signer.
pub struct Witness<S: StateStore, G: CheckpointSigner> {
    logs: HashMap<String, LogConfig>,
    /// Per log: the ledger ids (lowercase hex) whose v3 checkpoints are accepted. A log without an entry takes no v3
    /// checkpoint; a log with one takes nothing else.
    v3_ledgers: HashMap<String, HashSet<String>>,
    store: S,
    signer: G,
    /// Per configured log: the statement last signed for a checkpoint at the stored state, so an identical replay is
    /// answered without a new signature. At most one entry per configured log; in memory only.
    replays: Mutex<HashMap<String, Replay>>,
    /// How far (seconds) a checkpoint's timestamp may be ahead of the witness clock.
    max_future_secs: u64,
}

/// The default for how far a checkpoint's timestamp may be ahead of the witness clock: 10 minutes.
pub const DEFAULT_MAX_FUTURE_SECS: u64 = 600;

/// A statement signed for an unchanged state, and the checkpoint and state it answers.
struct Replay {
    checkpoint: Checkpoint,
    state: State,
    statement: String,
}

impl<S: StateStore, G: CheckpointSigner> Witness<S, G> {
    /// Build a witness. Each `log_id` must equal [`log_id_for`] of its key and be unique, and at
    /// least one log is required.
    pub fn new(logs: Vec<LogConfig>, store: S, signer: G) -> Result<Self, WitnessError> {
        if logs.is_empty() {
            return Err(WitnessError::Invalid(
                "at least one log must be configured".into(),
            ));
        }
        let mut map = HashMap::new();
        for cfg in logs {
            let expected = log_id_for(&cfg.pubkey_hex);
            if expected.is_empty() || expected != cfg.log_id {
                return Err(WitnessError::Invalid(
                    "log_id is not the BLAKE3 of the log public key".into(),
                ));
            }
            if map.insert(cfg.log_id.clone(), cfg).is_some() {
                return Err(WitnessError::Invalid("duplicate log_id".into()));
            }
        }
        Ok(Witness {
            logs: map,
            v3_ledgers: HashMap::new(),
            store,
            signer,
            replays: Mutex::new(HashMap::new()),
            max_future_secs: DEFAULT_MAX_FUTURE_SECS,
        })
    }

    /// The same witness, accepting v3 checkpoints of exactly these ledgers (64 lowercase hex digits each) for the log
    /// `log_id`. From then on that log takes no v1 or v2 checkpoint: two versions on one key would let the holder of the
    /// key show the witness two histories. Refused: a log that is not configured or already listed, an empty list, a
    /// malformed or repeated ledger id.
    pub fn with_v3_ledgers(
        mut self,
        log_id: &str,
        ledgers: &[String],
    ) -> Result<Self, WitnessError> {
        let bad = |m: &str| Err(WitnessError::Invalid(m.into()));
        if !self.logs.contains_key(log_id) || self.v3_ledgers.contains_key(log_id) {
            return bad("the ledger list names a log that is not configured, or names it twice");
        }
        let mut set = HashSet::new();
        for l in ledgers {
            let hex = l.len() == 64 && l.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
            if !hex || !set.insert(l.clone()) {
                return bad("a ledger id is not 64 lowercase hex digits, or is repeated");
            }
        }
        if set.is_empty() {
            return bad("an empty ledger list");
        }
        self.v3_ledgers.insert(log_id.to_string(), set);
        Ok(self)
    }

    /// The same witness with another limit on how far (seconds) a checkpoint's timestamp may be ahead of its clock.
    pub fn with_max_future_secs(mut self, secs: u64) -> Self {
        self.max_future_secs = secs;
        self
    }

    /// The witness public key, lowercase hex.
    pub fn pubkey_hex(&self) -> String {
        self.signer.pubkey_hex()
    }

    /// Handle one request body at witness time `now`; returns the statement JSON. Nothing is
    /// returned unless the new state was stored.
    pub fn cosign(&self, body: &str, now: u64) -> Result<String, WitnessError> {
        let req = decode_request(body)?;
        let cfg = self.logs.get(&req.log_id).ok_or(WitnessError::UnknownLog)?;
        let cp = &req.checkpoint;
        // the signature is checked under the checkpoint's own version: every field that version signs is bound
        let signed_ok = match &req.signed {
            AnyCheckpoint::V1(c) => c.verify_signature(&cfg.pubkey_hex),
            AnyCheckpoint::V2(c) => c.verify_signature(&cfg.pubkey_hex),
            AnyCheckpoint::V3(c) => c.verify_signature(&cfg.pubkey_hex),
        };
        if !signed_ok {
            return Err(WitnessError::BadSignature);
        }
        // one log key, one kind of history: listed v3 ledgers, or v1 and v2 (see `with_v3_ledgers`)
        let accepted = match (self.v3_ledgers.get(&req.log_id), &req.signed) {
            (None, AnyCheckpoint::V3(_)) => false,
            (None, _) => true,
            (Some(listed), AnyCheckpoint::V3(c)) => listed.contains(&hex::encode(c.log_id)),
            (Some(_), _) => false,
        };
        if !accepted {
            return Err(WitnessError::LedgerNotAccepted);
        }
        // the state is the memory, the list only the permission: a key that has had v3 cosigned takes no older version,
        // whatever the configuration says now
        let marker = v3_marker(&req.log_id);
        let v3 = matches!(req.signed, AnyCheckpoint::V3(_));
        if !v3 && self.store.get(&marker).map_err(store_failure)?.is_some() {
            return Err(WitnessError::LedgerNotAccepted);
        }
        // ledgers that share a key keep separate state when their checkpoints name them (v3)
        let key = req.state_key();
        if cp.timestamp > now.saturating_add(self.max_future_secs) {
            return Err(WitnessError::TimestampInFuture);
        }
        let stored = self.store.get_with_time(&key).map_err(store_failure)?;
        let mut last_timestamp = None;
        let (previous, version) = match stored {
            None => {
                if !cfg.allow_first {
                    return Err(WitnessError::FirstNotAllowed);
                }
                if !req.consistency.is_empty() {
                    return Err(WitnessError::BadConsistency);
                }
                (None, None)
            }
            Some((old, last, version)) => {
                self.check_extension(&key, &old, &req, now)?;
                // after the extension checks, so a contradicting checkpoint is still recorded as evidence
                if last.is_some_and(|t| cp.timestamp < t) {
                    return Err(WitnessError::TimestampBackwards);
                }
                last_timestamp = last;
                (Some(old), Some(version))
            }
        };
        let new_state = State {
            size: cp.size,
            root: cp.root,
        };
        // an identical replay at the stored state: every check above has passed; answer what was signed for it
        if previous == Some(new_state) {
            if let Ok(r) = self.replays.lock() {
                if let Some(c) = r.get(&key) {
                    if c.state == new_state && c.checkpoint == *cp {
                        return Ok(c.statement.clone());
                    }
                }
            }
        }
        let fields = StatementFields {
            log_id: req.log_id.clone(),
            size: cp.size as u64,
            root: hex::encode(cp.root),
            log_timestamp: cp.timestamp,
            witness_time: now,
            previous_size: previous.map_or(0, |p| p.size as u64),
            previous_root: previous
                .map_or_else(|| NO_PREVIOUS_ROOT.to_string(), |p| hex::encode(p.root)),
            witness_pubkey: self.signer.pubkey_hex(),
        };
        let ledger = match &req.signed {
            AnyCheckpoint::V3(c) => Some(StatementLedger {
                ledger_id: hex::encode(c.log_id),
                role: c.role.clone(),
            }),
            _ => None,
        };
        let digest = digest_for(&fields, ledger.as_ref());
        let sig = self
            .signer
            .try_sign_hex(&digest)
            .map_err(|e| WitnessError::Sign(e.to_string()))?;
        if !entropa_core::verify_hex(&fields.witness_pubkey, &digest, &sig) {
            return Err(WitnessError::Sign(
                "the signature does not verify under the witness key".into(),
            ));
        }
        let statement = statement_json(&fields, ledger.as_ref(), &sig);
        // An unchanged state with the stored timestamp needs no write: the statement only repeats what is already
        // stored. A newer timestamp (or none stored yet) is written with the state in the same step, by a store that keeps
        // timestamps; one that keeps none is written only when the state changes.
        // written before the v3 state itself: if it cannot be kept, nothing is signed out
        if v3 {
            self.remember_v3(&marker, &new_state)?;
        }
        let time_moved = self.store.stores_time() && last_timestamp != Some(cp.timestamp);
        if previous != Some(new_state) || time_moved {
            self.store
                .compare_and_swap_with_time(&key, version.as_deref(), &new_state, cp.timestamp)
                .map_err(store_failure)?;
        } else if let Ok(mut r) = self.replays.lock() {
            // keyed by a configured log id (unknown logs were refused above), and for v3 by its ledger too: one entry per ledger the
            // log key has signed for
            r.insert(
                key.clone(),
                Replay {
                    checkpoint: cp.clone(),
                    state: new_state,
                    statement: statement.clone(),
                },
            );
        }
        Ok(statement)
    }

    /// Rollback, equivocation and consistency checks against the stored state.
    /// Keep the fact that a key has had a v3 checkpoint cosigned, once.
    fn remember_v3(&self, marker: &str, first: &State) -> Result<(), WitnessError> {
        if self.store.get(marker).map_err(store_failure)?.is_some() {
            return Ok(());
        }
        match self.store.compare_and_swap(marker, None, first) {
            // another writer kept it first
            Err(StoreError::Conflict) if matches!(self.store.get(marker), Ok(Some(_))) => Ok(()),
            r => r.map_err(store_failure),
        }
    }

    fn check_extension(
        &self,
        log_id: &str,
        old: &State,
        req: &crate::Request,
        now: u64,
    ) -> Result<(), WitnessError> {
        let cp = &req.checkpoint;
        if cp.size < old.size {
            return Err(WitnessError::Rollback);
        }
        if cp.size == old.size {
            if cp.root != old.root {
                self.record(log_id, old, req, now);
                return Err(WitnessError::Equivocation);
            }
            return if req.consistency.is_empty() {
                Ok(())
            } else {
                Err(WitnessError::BadConsistency)
            };
        }
        if old.size == 0 {
            return if req.consistency.is_empty() {
                Ok(())
            } else {
                Err(WitnessError::BadConsistency)
            };
        }
        if verify_consistency(&old.root, old.size, &cp.root, cp.size, &req.consistency) {
            Ok(())
        } else {
            self.record(log_id, old, req, now);
            Err(WitnessError::BadConsistency)
        }
    }

    /// Best-effort evidence of a signed checkpoint that contradicts the stored one.
    fn record(&self, log_id: &str, old: &State, req: &crate::Request, now: u64) {
        let evidence = serde_json::json!({
            "type": "witness.evidence",
            "log_id": log_id,
            "witness_time": now,
            "stored": {"size": old.size, "root": hex::encode(old.root)},
            "received": serde_json::to_value(&req.checkpoint).unwrap_or_default(),
        });
        // a failed evidence write must not turn a refusal into an acceptance
        let _ = self
            .store
            .record_equivocation(log_id, &evidence.to_string());
    }
}

/// Where the store remembers that the key of `log_id` has had v3 state: shaped like a ledger's state key, under an id no
/// ledger is given.
fn v3_marker(log_id: &str) -> String {
    let id = blake3::hash(format!("entropa-witness-v3-memory\0{log_id}").as_bytes());
    format!("{log_id}/{}", hex::encode(id.as_bytes()))
}

fn store_failure(e: StoreError) -> WitnessError {
    match e {
        StoreError::Conflict => WitnessError::StoreConflict,
        StoreError::Failed(m) => WitnessError::Store(m),
    }
}
