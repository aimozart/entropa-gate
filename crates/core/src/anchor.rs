//! INS2 slice 1 (docs/THREAT-MODEL-OPERATOR.md): checkpoint v2 (counter and a link to the previous checkpoint), outside anchors, and the verifier's closed result with a fixed precedence.
//! Pure functions over parsed data: no files, no network, no clock, no randomness.
use crate::merkle::Hash;
use crate::signer::{CheckpointSigner, SignError};
use crate::transparency_log::Checkpoint;

/// The domain tag at the start of every v2 checkpoint digest.
pub const V2_DOMAIN: &[u8] = b"entropa-checkpoint-v2\0";

/// A v2 checkpoint: the v1 fields plus a counter and the chain digest of the previous checkpoint (all zero for the first).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CheckpointV2 {
    /// 1 for the first checkpoint, then +1 for each (also when the size is unchanged).
    pub counter: u64,
    /// `chain_digest` of the previous checkpoint; zero for the first.
    #[serde(with = "crate::merkle::hex_hash")]
    pub prev: Hash,
    /// Merkle root at `size`.
    #[serde(with = "crate::merkle::hex_hash")]
    pub root: Hash,
    /// Records covered.
    pub size: usize,
    /// Caller-supplied time, signed.
    pub timestamp: u64,
    /// Hex ML-DSA verifying key of the signer.
    pub proposer_pubkey: String,
    /// Hex ML-DSA signature over [`digest_v2`].
    pub signature: String,
}

/// Either kind of checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnyCheckpoint {
    /// Signs root, size and time only (no rollback protection).
    V1(Checkpoint),
    /// Signs a domain tag, a counter, the previous digest, root, size and time.
    V2(CheckpointV2),
    /// The v2 fields plus the ledger's log id and role, under the v3 domain tag.
    V3(CheckpointV3),
}

/// The bytes a v2 checkpoint signs: domain tag, counter, previous digest, root, size, time (big-endian integers).
pub fn digest_v2(counter: u64, prev: &Hash, root: &Hash, size: usize, timestamp: u64) -> Vec<u8> {
    let mut d = Vec::with_capacity(V2_DOMAIN.len() + 8 + 32 + 32 + 8 + 8);
    d.extend_from_slice(V2_DOMAIN);
    d.extend_from_slice(&counter.to_be_bytes());
    d.extend_from_slice(prev);
    d.extend_from_slice(root);
    d.extend_from_slice(&(size as u64).to_be_bytes());
    d.extend_from_slice(&timestamp.to_be_bytes());
    d
}

impl CheckpointV2 {
    /// The digest that this checkpoint's signature covers.
    pub fn digest(&self) -> Vec<u8> {
        digest_v2(
            self.counter,
            &self.prev,
            &self.root,
            self.size,
            self.timestamp,
        )
    }
    /// The hash the NEXT checkpoint carries as `prev`: it covers the signed bytes and the signature.
    pub fn chain_digest(&self) -> Hash {
        let mut h = blake3::Hasher::new();
        h.update(b"entropa-checkpoint-chain-v2\0");
        h.update(&self.digest());
        h.update(self.signature.as_bytes());
        *h.finalize().as_bytes()
    }
    /// Does the signature verify under `expected_pubkey_hex`, and is that the key the checkpoint claims?
    pub fn verify_signature(&self, expected_pubkey_hex: &str) -> bool {
        self.proposer_pubkey == expected_pubkey_hex
            && crate::pqc::verify_hex(expected_pubkey_hex, &self.digest(), &self.signature)
    }
}

/// Sign a v2 checkpoint through any signer. The signature is checked under the signer's own key before it is returned.
pub fn sign_v2<S: CheckpointSigner>(
    signer: &S,
    counter: u64,
    prev: &Hash,
    root: &Hash,
    size: usize,
    timestamp: u64,
) -> Result<CheckpointV2, SignError> {
    let digest = digest_v2(counter, prev, root, size, timestamp);
    let signature = signer.try_sign_hex(&digest)?;
    let pubkey = signer.pubkey_hex();
    if !crate::pqc::verify_hex(&pubkey, &digest, &signature) {
        return Err(SignError::Backend(
            "signature does not verify under the signer's public key".into(),
        ));
    }
    Ok(CheckpointV2 {
        counter,
        prev: *prev,
        root: *root,
        size,
        timestamp,
        proposer_pubkey: pubkey,
        signature,
    })
}

/// The domain tag at the start of every v3 checkpoint digest (differs from v2's, so a signature of one never verifies as the other).
pub const V3_DOMAIN: &[u8] = b"entropa-checkpoint-v3\0";

/// A v3 checkpoint: the v2 fields plus the ledger's identity (a log id chosen once when the ledger is made, and its role), so a
/// checkpoint of one ledger never verifies as one of another ledger signed by the same key.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CheckpointV3 {
    /// The ledger's log id: 32 bytes chosen once when the ledger is made.
    #[serde(with = "crate::merkle::hex_hash")]
    pub log_id: Hash,
    /// The ledger's role (see [`role_ok`]).
    pub role: String,
    /// 1 for the first v3 checkpoint, then +1 for each.
    pub counter: u64,
    /// `chain_digest` of the previous checkpoint; zero for the first.
    #[serde(with = "crate::merkle::hex_hash")]
    pub prev: Hash,
    /// Merkle root at `size`.
    #[serde(with = "crate::merkle::hex_hash")]
    pub root: Hash,
    /// Records covered.
    pub size: usize,
    /// Caller-supplied time, signed.
    pub timestamp: u64,
    /// Hex ML-DSA verifying key of the signer.
    pub proposer_pubkey: String,
    /// Hex ML-DSA signature over [`digest_v3`].
    pub signature: String,
}

/// A role name a v3 checkpoint may carry: 1 to 32 bytes of lower-case ASCII letters.
pub fn role_ok(role: &str) -> bool {
    (1..=32).contains(&role.len()) && role.bytes().all(|b| b.is_ascii_lowercase())
}

/// The bytes a v3 checkpoint signs: domain tag, log id, role length (one byte) and role, counter, previous digest, root, size,
/// time (big-endian integers). `None` for a role that [`role_ok`] refuses.
pub fn digest_v3(
    log_id: &Hash,
    role: &str,
    counter: u64,
    prev: &Hash,
    root: &Hash,
    size: usize,
    timestamp: u64,
) -> Option<Vec<u8>> {
    if !role_ok(role) {
        return None;
    }
    let mut d = Vec::with_capacity(V3_DOMAIN.len() + 32 + 1 + role.len() + 8 + 32 + 32 + 8 + 8);
    d.extend_from_slice(V3_DOMAIN);
    d.extend_from_slice(log_id);
    // role_ok bounds the length to 32, so it fits one byte
    d.push(role.len() as u8);
    d.extend_from_slice(role.as_bytes());
    d.extend_from_slice(&counter.to_be_bytes());
    d.extend_from_slice(prev);
    d.extend_from_slice(root);
    d.extend_from_slice(&(size as u64).to_be_bytes());
    d.extend_from_slice(&timestamp.to_be_bytes());
    Some(d)
}

impl CheckpointV3 {
    /// The digest that this checkpoint's signature covers (`None` for a role [`role_ok`] refuses).
    pub fn digest(&self) -> Option<Vec<u8>> {
        digest_v3(
            &self.log_id,
            &self.role,
            self.counter,
            &self.prev,
            &self.root,
            self.size,
            self.timestamp,
        )
    }
    /// The hash the NEXT checkpoint carries as `prev`: it covers the signed bytes and the signature.
    pub fn chain_digest(&self) -> Hash {
        let mut h = blake3::Hasher::new();
        h.update(b"entropa-checkpoint-chain-v3\0");
        // a refused role has no signed bytes; its chain digest still differs from any valid one (the role is hashed instead)
        match self.digest() {
            Some(d) => h.update(&d),
            None => h.update(self.role.as_bytes()),
        };
        h.update(self.signature.as_bytes());
        *h.finalize().as_bytes()
    }
    /// Does the signature verify under `expected_pubkey_hex`, is that the key the checkpoint claims, and is the role valid?
    pub fn verify_signature(&self, expected_pubkey_hex: &str) -> bool {
        let Some(digest) = self.digest() else {
            return false;
        };
        self.proposer_pubkey == expected_pubkey_hex
            && crate::pqc::verify_hex(expected_pubkey_hex, &digest, &self.signature)
    }
}

/// Sign a v3 checkpoint through any signer. The signature is checked under the signer's own key before it is returned.
#[allow(clippy::too_many_arguments)]
pub fn sign_v3<S: CheckpointSigner>(
    signer: &S,
    log_id: &Hash,
    role: &str,
    counter: u64,
    prev: &Hash,
    root: &Hash,
    size: usize,
    timestamp: u64,
) -> Result<CheckpointV3, SignError> {
    let digest = digest_v3(log_id, role, counter, prev, root, size, timestamp)
        .ok_or_else(|| SignError::Backend("the checkpoint role is not valid".into()))?;
    let signature = signer.try_sign_hex(&digest)?;
    let pubkey = signer.pubkey_hex();
    if !crate::pqc::verify_hex(&pubkey, &digest, &signature) {
        return Err(SignError::Backend(
            "signature does not verify under the signer's public key".into(),
        ));
    }
    Ok(CheckpointV3 {
        log_id: *log_id,
        role: role.to_string(),
        counter,
        prev: *prev,
        root: *root,
        size,
        timestamp,
        proposer_pubkey: pubkey,
        signature,
    })
}

/// What an outside holder keeps: hash-only (size, root, optional counter) and, better, the signed checkpoint itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    /// Records covered.
    pub size: usize,
    /// Root at `size`.
    pub root: Hash,
    /// v2 counter, when known.
    pub counter: Option<u64>,
    /// The signed checkpoint the anchor was made from, when kept.
    pub signed: Option<AnyCheckpoint>,
}

/// The verifier's closed result. `assess` never returns `FormatError` (the reader raises it before parsing succeeds and it always wins).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The input could not be parsed (raised by the reader).
    FormatError,
    /// A checkpoint's signature does not verify under the key it claims.
    SignatureInvalid,
    /// A checkpoint is validly signed by a key other than the expected one, with no rotation record.
    KeyChangedUnlogged,
    /// Checkpoints and records disagree (root, size, chain or counter).
    CheckpointMismatch,
    /// The key signed two different roots for one size or counter.
    ForkDetected,
    /// A hash-only anchor's root differs from the root recomputed at its size.
    RewrittenSinceAnchor,
    /// The ledger is older or shorter than an anchor.
    RolledBack,
    /// A higher counter carries an earlier time.
    ClockRegression,
    /// The install expects an anchor and none is given.
    AnchorMissing,
    /// Consistent with an anchor of this size; says nothing about records after it.
    OkAnchored(usize),
    /// Verified, and no outside copy exists to compare with.
    OkUnanchored,
}

impl Verdict {
    /// The closed code string.
    pub fn code(&self) -> &'static str {
        match self {
            Verdict::FormatError => "format_error",
            Verdict::SignatureInvalid => "signature_invalid",
            Verdict::KeyChangedUnlogged => "key_changed_unlogged",
            Verdict::CheckpointMismatch => "checkpoint_mismatch",
            Verdict::ForkDetected => "fork_detected",
            Verdict::RewrittenSinceAnchor => "rewritten_since_anchor",
            Verdict::RolledBack => "rolled_back",
            Verdict::ClockRegression => "clock_regression",
            Verdict::AnchorMissing => "anchor_missing",
            Verdict::OkAnchored(_) => "ok_anchored",
            Verdict::OkUnanchored => "ok_unanchored",
        }
    }
}

impl AnyCheckpoint {
    fn size(&self) -> usize {
        match self {
            AnyCheckpoint::V1(c) => c.size,
            AnyCheckpoint::V2(c) => c.size,
            AnyCheckpoint::V3(c) => c.size,
        }
    }
    fn root(&self) -> Hash {
        match self {
            AnyCheckpoint::V1(c) => c.root,
            AnyCheckpoint::V2(c) => c.root,
            AnyCheckpoint::V3(c) => c.root,
        }
    }
    fn pubkey(&self) -> &str {
        match self {
            AnyCheckpoint::V1(c) => &c.proposer_pubkey,
            AnyCheckpoint::V2(c) => &c.proposer_pubkey,
            AnyCheckpoint::V3(c) => &c.proposer_pubkey,
        }
    }
    /// The signature verifies under the key the checkpoint itself claims.
    fn valid_under_own_key(&self) -> bool {
        match self {
            AnyCheckpoint::V1(c) => c.verify_signature(&c.proposer_pubkey),
            AnyCheckpoint::V2(c) => c.verify_signature(&c.proposer_pubkey),
            AnyCheckpoint::V3(c) => c.verify_signature(&c.proposer_pubkey),
        }
    }
    fn counter(&self) -> Option<u64> {
        match self {
            AnyCheckpoint::V1(_) => None,
            AnyCheckpoint::V2(c) => Some(c.counter),
            AnyCheckpoint::V3(c) => Some(c.counter),
        }
    }
}

/// The root over the first `size` leaves (the empty log reports the hash of the empty leaf, as the log does).
fn root_at(leaves: &[Hash], size: usize) -> Option<Hash> {
    if size > leaves.len() {
        return None;
    }
    Some(crate::merkle::root(&leaves[..size]).unwrap_or_else(|| crate::merkle::leaf_hash(b"")))
}

/// The v2 and v3 checkpoints form one chain: counters 1, 2, 3.. with each `prev` equal to the chain digest of the one before (zero
/// for the first). A ledger may start v1, continue v2 and then v3; nothing older may follow a newer one (a downgrade), and every v3
/// checkpoint names the same log id and role.
fn chain_ok(cps: &[AnyCheckpoint]) -> bool {
    // the chain position after the last v2 or v3 checkpoint: (counter, chain digest, it was v3)
    let mut last: Option<(u64, Hash, bool)> = None;
    let mut ledger: Option<(&Hash, &str)> = None;
    for c in cps {
        let (counter, prev, v3) = match c {
            AnyCheckpoint::V1(_) => {
                if last.is_some() {
                    return false;
                }
                continue;
            }
            AnyCheckpoint::V2(c) => (c.counter, c.prev, false),
            AnyCheckpoint::V3(c) => {
                if ledger.is_some_and(|(l, r)| *l != c.log_id || r != c.role) {
                    return false;
                }
                ledger = Some((&c.log_id, &c.role));
                (c.counter, c.prev, true)
            }
        };
        if !v3 && last.is_some_and(|(_, _, was_v3)| was_v3) {
            return false;
        }
        let (want_counter, want_prev) = match last {
            None => (1, [0u8; 32]),
            Some((n, d, _)) => (n + 1, d),
        };
        if counter != want_counter || prev != want_prev {
            return false;
        }
        let digest = match c {
            AnyCheckpoint::V2(c) => c.chain_digest(),
            AnyCheckpoint::V3(c) => c.chain_digest(),
            AnyCheckpoint::V1(_) => return false,
        };
        last = Some((counter, digest, v3));
    }
    true
}

fn clock_ok(cps: &[AnyCheckpoint]) -> bool {
    let mut last = 0u64;
    for c in cps {
        let ts = match c {
            AnyCheckpoint::V1(_) => continue,
            AnyCheckpoint::V2(c) => c.timestamp,
            AnyCheckpoint::V3(c) => c.timestamp,
        };
        if ts < last {
            return false;
        }
        last = ts;
    }
    true
}

/// The verifier. Precedence (the first that applies wins): format_error, signature_invalid, key_changed_unlogged, checkpoint_mismatch, fork_detected,
/// rewritten_since_anchor, rolled_back, clock_regression, anchor_missing, then ok_anchored(N) or ok_unanchored.
pub fn assess(
    leaves: &[Hash],
    checkpoints: &[AnyCheckpoint],
    anchors: &[Anchor],
    expected_pubkey_hex: &str,
    expect_anchor: bool,
) -> Verdict {
    if checkpoints.iter().any(|c| !c.valid_under_own_key()) {
        return Verdict::SignatureInvalid;
    }
    if checkpoints
        .iter()
        .any(|c| c.pubkey() != expected_pubkey_hex)
    {
        return Verdict::KeyChangedUnlogged;
    }
    // records and checkpoints agree: every checkpoint's root is the root of its prefix, sizes never shrink, the last covers exactly the records present, the v2 chain is intact
    let mut prev_size = 0usize;
    for c in checkpoints {
        if c.size() < prev_size || root_at(leaves, c.size()) != Some(c.root()) {
            return Verdict::CheckpointMismatch;
        }
        prev_size = c.size();
    }
    if checkpoints.last().map_or(0, AnyCheckpoint::size) != leaves.len() || !chain_ok(checkpoints) {
        return Verdict::CheckpointMismatch;
    }
    let signed_anchor = |a: &Anchor| -> Option<AnyCheckpoint> {
        a.signed
            .clone()
            .filter(|s| s.valid_under_own_key() && s.pubkey() == expected_pubkey_hex)
    };
    // fork: a validly signed anchor and a validly signed checkpoint of the ledger disagree at one size (or one counter)
    for a in anchors {
        if let Some(s) = signed_anchor(a) {
            for c in checkpoints {
                // one size, or one counter: either way the key signed two roots for one slot
                let same_slot = s.size() == c.size()
                    || matches!((s.counter(), c.counter()), (Some(x), Some(y)) if x == y);
                if same_slot && s.root() != c.root() {
                    return Verdict::ForkDetected;
                }
            }
        }
    }
    for a in anchors {
        if a.size <= leaves.len() && root_at(leaves, a.size) != Some(a.root) {
            return Verdict::RewrittenSinceAnchor;
        }
    }
    let last_counter = checkpoints.iter().rev().find_map(AnyCheckpoint::counter);
    for a in anchors {
        let shorter = leaves.len() < a.size;
        let older = a
            .counter
            .is_some_and(|ac| last_counter.is_none_or(|lc| lc < ac));
        if shorter || older {
            return Verdict::RolledBack;
        }
    }
    if !clock_ok(checkpoints) {
        return Verdict::ClockRegression;
    }
    match anchors.iter().map(|a| a.size).max() {
        Some(n) => Verdict::OkAnchored(n),
        None if expect_anchor => Verdict::AnchorMissing,
        None => Verdict::OkUnanchored,
    }
}
