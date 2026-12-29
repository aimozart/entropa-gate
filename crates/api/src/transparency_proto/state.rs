//! `ProtoState` — one independent Merkle tree per customer, behind one map.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use entropa_core::pqc::Probe;
use entropa_core::transparency_log::{Checkpoint, TransparencyLog};

use super::rate_tier::{self, RateTier};
use crate::transparency_persistence::{self, Saved};

pub(super) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// One customer's own tree: their own log, their own latest checkpoint, never mixed
/// with or provable against another customer's records. Not secret: the read
/// endpoints serve it to anyone who names the partner's slug.
pub(super) struct PartnerLog {
    pub(super) log: TransparencyLog,
    pub(super) latest_checkpoint: Option<Checkpoint>,
    /// The real moment each record was submitted (unix seconds), index-aligned
    /// with `log`'s own records -- this is the actual point of the product
    /// ("timestamped proof of activity"), persisted alongside each record, never
    /// approximated from a shared checkpoint timestamp.
    pub(super) submitted_at: Vec<u64>,
    /// Submission timestamps within the trailing hour -- purely an operational
    /// throughput signal (see `rate_tier`), never persisted, never part of the
    /// audit trail itself. Resets on redeploy, which is fine for what it's for.
    rate_window: std::collections::VecDeque<u64>,
    /// The highest rate tier already alerted on, so a sustained high rate emails
    /// once per crossing rather than on every single submission. Re-arms if the
    /// rate drops back down and later crosses again.
    alerted_tier: RateTier,
}

impl PartnerLog {
    fn new() -> Self {
        Self {
            log: TransparencyLog::new(),
            latest_checkpoint: None,
            submitted_at: Vec::new(),
            rate_window: std::collections::VecDeque::new(),
            alerted_tier: RateTier::default(),
        }
    }
}

/// Shared state for the router — a single in-process writer (matching the design
/// this whole prototype exists to prove out: no peer networking, no quorum), holding
/// one independent tree per customer behind one map. A single lock across all
/// partners is a deliberate simplicity choice at this traffic scale, not a
/// performance-tuned design -- correct first, matching this project's own standing
/// practice of proving correctness before optimizing for concurrency nobody's hit yet.
/// Who may submit over HTTP (`POST /api/tx`): a partner's own API key, and the partner is the key's.
pub(super) enum PartnerKeys {
    /// No keys: every submission is refused (local runs and tests that never submit over HTTP).
    None,
    /// The Admin CRM's partner registry, cached like the ingest tier's (production).
    Directory(crate::partner_directory::CachedPartnerDirectory),
    /// Fixed (key hash, slug) pairs (tests).
    Fixed(Vec<(String, String)>),
}

impl PartnerKeys {
    /// The slug of the partner whose key this is, if any.
    pub(super) async fn slug_for(&self, raw_key: &str) -> Option<String> {
        match self {
            PartnerKeys::None => None,
            PartnerKeys::Directory(d) => {
                use crate::partner_directory::PartnerDirectory;
                d.authenticate(raw_key).await.map(|p| p.slug)
            }
            PartnerKeys::Fixed(pairs) => {
                let h = crate::admin::crypto::hash_key(raw_key);
                pairs
                    .iter()
                    .find(|(kh, _)| crate::secret::secret_eq(kh.as_bytes(), h.as_bytes()))
                    .map(|(_, slug)| slug.clone())
            }
        }
    }

    /// Whether `slug` is a partner: always with no registry (local runs and tests), from the registry otherwise; `None`
    /// when the registry has never been read.
    pub(super) async fn knows(&self, slug: &str) -> Option<bool> {
        match self {
            PartnerKeys::None => Some(true),
            PartnerKeys::Directory(d) => d.has_slug(slug).await,
            PartnerKeys::Fixed(pairs) => Some(pairs.iter().any(|(_, s)| s == slug)),
        }
    }
}

/// How long a wiped partner's queued messages are refused by this instance whatever the registry cache says: longer than
/// the registry cache's own TTL (30 s), after which the registry no longer lists the partner.
const WIPED_HOLD: std::time::Duration = std::time::Duration::from_secs(120);

/// What became of a queued message that was not recorded.
pub(crate) enum NotQueued {
    /// It can never be recorded (its class): acknowledge and drop it.
    Drop(&'static str),
    /// A retry may record it: leave it to be delivered again.
    Retry,
}

/// Why an append was not made.
pub(super) enum Refused {
    /// The partner's tree was just wiped.
    Wiped,
    /// Another writer kept taking the next index (after [`MAX_TAKEN_TRIES`] tries): try again later.
    Busy,
    /// The submission's id is stored already with a different record (a key used again for another submission).
    Reused,
    /// Anything else (the save failed, the partner is not a valid slug, the tree could not be reloaded).
    Other(String),
}

impl Refused {
    pub(super) fn text(&self) -> String {
        match self {
            Refused::Wiped => "the partner's account was cancelled".to_string(),
            Refused::Busy => {
                "another writer is appending to this partner's log; try again".to_string()
            }
            Refused::Reused => {
                "this idempotency key was used for a different submission".to_string()
            }
            Refused::Other(e) => e.clone(),
        }
    }
}

/// Tries at an append when another writer keeps taking the next index.
const MAX_TAKEN_TRIES: usize = 3;

/// Where records are saved durably before they join a partner's tree.
pub(super) enum RecordStore {
    /// Firestore (a deployment with a GCP project).
    Firestore,
    /// In memory (local runs and tests); a test can make every save fail.
    Memory(Mutex<MemoryRecords>),
}

#[derive(Default)]
pub(super) struct MemoryRecords {
    fail: bool,
    saved: HashMap<String, Vec<usize>>,
    /// (partner, submission id) -> index, for local runs (not bounded: a deployment keeps ids in Firestore).
    ids: HashMap<(String, String), usize>,
}

impl RecordStore {
    async fn save(
        &self,
        epoch: &str,
        partner: &str,
        index: usize,
        payload: &[u8],
        ts: u64,
        id: Option<&str>,
    ) -> Saved {
        match (self, id) {
            (RecordStore::Firestore, None) => {
                transparency_persistence::save_record_at(epoch, partner, index, payload, ts).await
            }
            (RecordStore::Firestore, Some(id)) => {
                transparency_persistence::save_record_once(epoch, partner, index, payload, ts, id)
                    .await
            }
            (RecordStore::Memory(m), id) => {
                let mut m = m.lock().unwrap();
                if m.fail {
                    return Saved::Failed;
                }
                if let Some(id) = id {
                    let k = (partner.to_string(), id.to_string());
                    if let Some(&i) = m.ids.get(&k) {
                        return Saved::Seen(i);
                    }
                    m.ids.insert(k, index);
                }
                m.saved.entry(partner.to_string()).or_default().push(index);
                Saved::Yes
            }
        }
    }
}

#[derive(Clone)]
pub struct ProtoState {
    pub(super) partners: Arc<Mutex<HashMap<String, PartnerLog>>>,
    pub(super) signer: Arc<Probe>,
    pub(super) epoch: Arc<str>,
    pub(super) keys: Arc<PartnerKeys>,
    store: Arc<RecordStore>,
    /// One writer at a time per partner, from choosing a record's index until it is saved and in the tree.
    writers: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    /// Queued messages dropped because they can never be recorded, by class.
    dropped: Arc<Mutex<HashMap<&'static str, u64>>>,
    /// Partners whose tree this instance wiped, and when.
    wiped: Arc<Mutex<HashMap<String, std::time::Instant>>>,
}

/// The stderr line for a dropped message: its class only, never any part of the message.
pub(super) fn drop_log_line(class: &str) -> String {
    format!("transparency: dropped a queued message that can never be recorded (class {class})")
}

#[derive(serde::Deserialize)]
struct QueuedMessage {
    partner: String,
    payload: String,
    #[serde(default)]
    label: Option<String>,
}

/// Decode one queued message (the ingest tier's JSON) into (partner, record). The error is the class of a message that can
/// never be recorded, however often it is redelivered: `message` (not the queued JSON), `partner` (not a plain slug) or
/// `too_large` (a field over the record limit).
pub(crate) fn decode_queued(data: &[u8]) -> Result<(String, Vec<u8>), &'static str> {
    let queued: QueuedMessage = serde_json::from_slice(data).map_err(|_| "message")?;
    if !transparency_persistence::is_valid_partner_slug(&queued.partner) {
        return Err("partner");
    }
    let record =
        entropa_core::transparency_log::encode_record(&queued.payload, queued.label.as_deref())
            .map_err(|_| "too_large")?;
    Ok((queued.partner, record))
}

impl ProtoState {
    /// In-memory only, no persistence — used by tests and local/offline runs. Real
    /// deployments use [`ProtoState::resume`] instead.
    pub fn new() -> Self {
        Self {
            partners: Arc::new(Mutex::new(HashMap::new())),
            signer: Arc::new(Probe::spawn()),
            epoch: Arc::from("local"),
            keys: Arc::new(PartnerKeys::None),
            store: Arc::new(RecordStore::Memory(Mutex::new(MemoryRecords::default()))),
            writers: Arc::new(Mutex::new(HashMap::new())),
            dropped: Arc::new(Mutex::new(HashMap::new())),
            wiped: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Count and log one queued message dropped because it can never be recorded (`class` only, never the message).
    pub(crate) fn record_drop(&self, class: &'static str) {
        *self.dropped.lock().unwrap().entry(class).or_insert(0) += 1;
        eprintln!("{}", drop_log_line(class));
    }

    /// How many queued messages of this class were dropped because they can never be recorded.
    pub fn dropped_messages(&self, class: &str) -> u64 {
        self.dropped
            .lock()
            .unwrap()
            .get(class)
            .copied()
            .unwrap_or(0)
    }

    /// For tests of an in-memory state: make every later save fail (`true`) or succeed again (`false`).
    pub fn fail_saves(&self, fail: bool) {
        if let RecordStore::Memory(m) = &*self.store {
            m.lock().unwrap().fail = fail;
        }
    }

    /// For tests of an in-memory state: how many records were saved for `partner`.
    pub fn saved_records(&self, partner: &str) -> usize {
        match &*self.store {
            RecordStore::Memory(m) => m.lock().unwrap().saved.get(partner).map_or(0, Vec::len),
            RecordStore::Firestore => 0,
        }
    }

    /// Like [`ProtoState::new`], but `POST /api/tx` takes these (raw key, partner slug) pairs. For tests.
    pub fn with_partner_keys(pairs: &[(&str, &str)]) -> Self {
        let mut s = Self::new();
        s.keys = Arc::new(PartnerKeys::Fixed(
            pairs
                .iter()
                .map(|(k, slug)| (crate::admin::crypto::hash_key(k), (*slug).to_string()))
                .collect(),
        ));
        s
    }

    /// Resume from Firestore: for every partner in the existing Admin CRM registry
    /// (`admin::store::try_list_partners` -- reusing infrastructure that already exists
    /// and is proven, rather than a new Firestore listing query), load and replay
    /// their private tree's persisted records. A partner with no records yet simply
    /// gets no entry -- their tree is created lazily on first submission. See
    /// `transparency_persistence`'s own doc comment for the honest O(n)-per-partner
    /// replay limitation this accepts for now. Err, and the service does not start, when the registry or any partner's
    /// records cannot be read whole: a tree resumed short would have its next record saved at a stored index.
    pub async fn resume(epoch: &str, signer: Probe) -> Result<Self, String> {
        let signer = Arc::new(signer);
        let known_partners = crate::admin::store::try_list_partners()
            .await
            .map_err(|()| "the partner registry could not be read".to_string())?;
        let mut partners = HashMap::new();
        let mut total_records = 0usize;
        for partner in &known_partners {
            let records = transparency_persistence::load_all_records(epoch, &partner.slug)
                .await
                .map_err(|e| format!("partner {}: {e}", partner.slug))?;
            if records.is_empty() {
                continue;
            }
            let mut log = TransparencyLog::new();
            let mut submitted_at = Vec::with_capacity(records.len());
            for (record, ts) in &records {
                log.append(record);
                submitted_at.push(*ts);
            }
            total_records += records.len();
            let latest_checkpoint = Some(log.checkpoint(&signer, now()));
            partners.insert(
                partner.slug.clone(),
                PartnerLog {
                    log,
                    latest_checkpoint,
                    submitted_at,
                    rate_window: std::collections::VecDeque::new(),
                    alerted_tier: RateTier::default(),
                },
            );
        }
        println!(
            "📦 transparency log resumed — epoch {epoch}, {} partner tree(s), {total_records} record(s) total",
            partners.len()
        );
        Ok(Self {
            partners: Arc::new(Mutex::new(partners)),
            signer,
            epoch: Arc::from(epoch),
            keys: Arc::new(PartnerKeys::Directory(
                crate::partner_directory::CachedPartnerDirectory::default(),
            )),
            store: Arc::new(if crate::persistence::project().is_some() {
                RecordStore::Firestore
            } else {
                RecordStore::Memory(Mutex::new(MemoryRecords::default()))
            }),
            writers: Arc::new(Mutex::new(HashMap::new())),
            dropped: Arc::new(Mutex::new(HashMap::new())),
            wiped: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn signer_pubkey_hex(&self) -> String {
        self.signer.pubkey_hex()
    }

    /// Record count for one partner's private tree. `0` for a partner with no tree
    /// yet -- not an error, just nothing submitted so far.
    pub fn len(&self, partner: &str) -> usize {
        self.partners
            .lock()
            .unwrap()
            .get(partner)
            .map(|p| p.log.len())
            .unwrap_or(0)
    }

    pub fn is_empty(&self, partner: &str) -> bool {
        self.len(partner) == 0
    }

    /// Total records across every customer's tree combined -- an aggregate service
    /// health signal only. Never used to answer a customer's own query (those are
    /// always scoped to their own tree via `len`/`ingest`/receipt lookups).
    pub fn total_len(&self) -> usize {
        self.partners
            .lock()
            .unwrap()
            .values()
            .map(|p| p.log.len())
            .sum()
    }

    pub fn partner_count(&self) -> usize {
        self.partners.lock().unwrap().len()
    }

    /// Append `payload` to `partner`'s own private tree (creating it on first use),
    /// persist it durably under that partner's own storage path, and checkpoint —
    /// the same core logic both the HTTP `submit_tx` handler and the queue-fed
    /// sequencer loop share, per `a stage record (not published)`. `Err` means
    /// the submission was *not* durably accepted and must not be reported as such by
    /// either caller.
    pub async fn ingest(&self, partner: &str, payload: &[u8]) -> Result<usize, String> {
        self.ingest_checked(partner, payload)
            .await
            .map_err(|r| r.text())
    }

    /// Record one queued message: dropped when its partner is not in the registry or was just wiped by this instance, left
    /// for redelivery when the registry cannot be read or the save fails.
    /// `id` is the submission's id (`q:` and the Pub/Sub message id): a repeat of it is acknowledged without appending.
    pub(crate) async fn ingest_queued(
        &self,
        partner: &str,
        payload: &[u8],
        id: Option<&str>,
    ) -> Result<usize, NotQueued> {
        match self.keys.knows(partner).await {
            Some(true) => {}
            Some(false) => return Err(NotQueued::Drop("partner_unknown")),
            None => return Err(NotQueued::Retry),
        }
        self.ingest_once(partner, payload, id)
            .await
            .map_err(|r| match r {
                Refused::Wiped => NotQueued::Drop("partner_cancelled"),
                // Pub/Sub ids are unique per message: a different body under a stored id can never be recorded
                Refused::Reused => NotQueued::Drop("id_reused"),
                Refused::Busy | Refused::Other(_) => NotQueued::Retry,
            })
    }

    /// The writer lock of one partner.
    fn writer(&self, partner: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.writers
            .lock()
            .unwrap()
            .entry(partner.to_string())
            .or_default()
            .clone()
    }

    fn was_wiped(&self, partner: &str) -> bool {
        let mut wiped = self.wiped.lock().unwrap();
        wiped.retain(|_, at| at.elapsed() < WIPED_HOLD);
        wiped.contains_key(partner)
    }

    /// Replace this instance's copy of `partner`'s tree with the stored one (another instance has appended to it). The
    /// signed checkpoint is kept until this instance appends and signs again, unless the stored tree does not extend the
    /// copy (it was wiped): then the checkpoint is over records that are gone, and the new tree is signed at once.
    async fn reload_partner(&self, partner: &str) -> Result<(), Refused> {
        let records = transparency_persistence::load_all_records(&self.epoch, partner)
            .await
            .map_err(Refused::Other)?;
        let mut log = TransparencyLog::new();
        let mut submitted_at = Vec::with_capacity(records.len());
        for (record, ts) in &records {
            log.append(record);
            submitted_at.push(*ts);
        }
        let mut partners = self.partners.lock().unwrap();
        let entry = partners
            .entry(partner.to_string())
            .or_insert_with(PartnerLog::new);
        let extends = (0..entry.log.len()).all(|i| entry.log.record(i) == log.record(i));
        entry.log = log;
        entry.submitted_at = submitted_at;
        if !extends {
            entry.latest_checkpoint =
                (!entry.log.is_empty()).then(|| entry.log.checkpoint(&self.signer, now()));
        }
        Ok(())
    }

    /// Whether the last of the `len` records this copy holds is the one stored there (same bytes and submission time).
    async fn tail_is_stored(&self, partner: &str, len: usize) -> Result<bool, Refused> {
        if len == 0 || matches!(*self.store, RecordStore::Memory(_)) {
            return Ok(true);
        }
        let held = {
            let partners = self.partners.lock().unwrap();
            partners.get(partner).and_then(|e| {
                let record = e.log.record(len - 1)?.to_vec();
                Some((record, *e.submitted_at.get(len - 1)?))
            })
        };
        match transparency_persistence::load_record_at(&self.epoch, partner, len - 1).await {
            Some(stored) => Ok(stored == held),
            None => Err(Refused::Other("could not read the stored tree".to_string())),
        }
    }

    /// Whether the record stored at `index` is `payload`. This instance's copy of the tree is not the judge: another
    /// instance may have appended to the tree, or wiped it and written it again. A copy that differs is reloaded, so the
    /// receipt answered from it is about the stored record.
    async fn stored_is(
        &self,
        partner: &str,
        index: usize,
        payload: &[u8],
    ) -> Result<bool, Refused> {
        let held = || {
            let partners = self.partners.lock().unwrap();
            partners
                .get(partner)
                .and_then(|e| e.log.record(index).map(<[u8]>::to_vec))
        };
        // in memory only, the copy is the store
        if matches!(*self.store, RecordStore::Memory(_)) {
            return Ok(held().is_some_and(|stored| stored == payload));
        }
        let Some(Some((stored, _))) =
            transparency_persistence::load_record_at(&self.epoch, partner, index).await
        else {
            return Err(Refused::Other(
                "could not read the stored submission".to_string(),
            ));
        };
        if held().as_ref() != Some(&stored) {
            self.reload_partner(partner).await?;
        }
        Ok(stored == payload)
    }

    pub(super) async fn ingest_checked(
        &self,
        partner: &str,
        payload: &[u8],
    ) -> Result<usize, Refused> {
        self.ingest_once(partner, payload, None).await
    }

    /// Record one submission. With an `id`, a submission already stored under that id is not stored again: its index is
    /// returned (this instance's copy of the tree is reloaded first when it does not hold that index yet).
    pub(super) async fn ingest_once(
        &self,
        partner: &str,
        payload: &[u8],
        id: Option<&str>,
    ) -> Result<usize, Refused> {
        // One real moment, captured once and reused everywhere below -- this is
        // the actual submission timestamp the product's whole "timestamped proof
        // of activity" claim rests on, not an approximation from a later
        // checkpoint or rate-tracking call.
        let submitted_at = now();

        // a partner name goes into storage paths: only a plain slug is accepted, before anything is built from it
        if !transparency_persistence::is_valid_partner_slug(partner) {
            return Err(Refused::Other(
                "the partner is not a valid slug".to_string(),
            ));
        }

        // one writer per partner from here until the record is saved and in the tree
        let writer = self.writer(partner);
        let _writing = writer.lock().await;
        // a tree wiped while this waited stays wiped
        if self.was_wiped(partner) {
            return Err(Refused::Wiped);
        }

        // the record is created durably FIRST, once, at the next free index; only a created record joins the tree and its
        // checkpoint. An index taken by another writer means this copy of the tree is behind: reload it and take the next.
        let mut tries = 0;
        let index = loop {
            let index = self.len(partner);
            // a tree wiped and written again by others is shorter or different at the end of this copy: never append
            // after records that are not stored
            if !self.tail_is_stored(partner, index).await? {
                tries += 1;
                if tries >= MAX_TAKEN_TRIES {
                    return Err(Refused::Busy);
                }
                self.reload_partner(partner).await?;
                continue;
            }
            match self
                .store
                .save(&self.epoch, partner, index, payload, submitted_at, id)
                .await
            {
                Saved::Yes => break index,
                Saved::Seen(seen) => {
                    // the same id is the same submission only with the same record (the encoding of its parsed fields)
                    let same = self.stored_is(partner, seen, payload).await?;
                    return if same { Ok(seen) } else { Err(Refused::Reused) };
                }
                Saved::Failed => {
                    return Err(Refused::Other(
                        "could not durably persist this submission".to_string(),
                    ))
                }
                Saved::Taken => {
                    tries += 1;
                    if tries >= MAX_TAKEN_TRIES {
                        return Err(Refused::Busy);
                    }
                    self.reload_partner(partner).await?;
                }
            }
        };
        {
            let mut partners = self.partners.lock().unwrap();
            let entry = partners
                .entry(partner.to_string())
                .or_insert_with(PartnerLog::new);
            let appended = entry.log.append(payload);
            entry.submitted_at.push(submitted_at);
            debug_assert_eq!(appended, index);
        }

        let crossing = {
            let mut partners = self.partners.lock().unwrap();
            let entry = partners
                .get_mut(partner)
                .expect("just inserted or already present above");
            let checkpoint = entry.log.checkpoint(&self.signer, now());
            entry.latest_checkpoint = Some(checkpoint);

            let rate = rate_tier::record_and_count(&mut entry.rate_window, submitted_at);
            let tier = rate_tier::classify_rate(rate);
            let previous = entry.alerted_tier;
            entry.alerted_tier = tier;
            (tier > previous).then_some((tier, rate))
        };

        // Fired outside the lock -- never hold a std::sync::Mutex across an
        // await. Best-effort: a failed/unset-credentials email must never fail
        // the underlying submission it's reporting on.
        if let Some((tier, rate)) = crossing {
            let subject = format!("Entropa — {partner} crossed {tier:?} rate");
            let body = format!(
                "Partner '{partner}' just crossed the {tier:?} attestation-rate tier: \
                 {rate} attestations in the trailing hour."
            );
            crate::gmail::send_email("aimozart@entropa.space", &subject, &body).await;
        }

        Ok(index)
    }

    /// Deletes a partner's entire private tree, in memory and durably in Firestore --
    /// the real account-cancellation wipe (the owner's explicit call, 2026-08-26: "we
    /// wipe it all after cancel"). Safe by construction: since each partner's tree
    /// was never shared with any other partner's, this can never invalidate anyone
    /// else's already-issued receipts. Returns `false` if the durable delete didn't
    /// fully succeed -- caller should not report the wipe as complete in that case.
    pub async fn delete_partner_tree(&self, partner: &str) -> bool {
        // the partner's writer is held for the whole wipe: a save in flight ends first and is wiped with the rest, and every
        // later one (a queued message, a racing submission) finds the partner wiped
        let writer = self.writer(partner);
        let _writing = writer.lock().await;
        self.wiped
            .lock()
            .unwrap()
            .insert(partner.to_string(), std::time::Instant::now());
        let persisted_ok = if crate::persistence::project().is_some() {
            transparency_persistence::delete_all_records(&self.epoch, partner).await
        } else {
            true
        };
        self.partners.lock().unwrap().remove(partner);
        persisted_ok
    }
}

impl Default for ProtoState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use entropa_core::transparency_log::verify_receipt;

    #[tokio::test]
    async fn ingest_appends_and_returns_the_assigned_index() {
        let state = ProtoState::new();
        let idx0 = state
            .ingest("acme", b"first")
            .await
            .expect("first ingest ok");
        let idx1 = state
            .ingest("acme", b"second")
            .await
            .expect("second ingest ok");
        assert_eq!(idx0, 0);
        assert_eq!(idx1, 1);
    }

    #[tokio::test]
    async fn ingest_result_is_immediately_fetchable_as_a_verified_receipt() {
        let state = ProtoState::new();
        let index = state.ingest("acme", b"real-record").await.unwrap();
        let partners = state.partners.lock().unwrap();
        let entry = partners.get("acme").unwrap();
        let checkpoint = entry.latest_checkpoint.clone().unwrap();
        let receipt = entry.log.receipt(index, &checkpoint).unwrap();
        drop(partners);
        assert!(verify_receipt(&receipt, &state.signer_pubkey_hex()));
    }

    #[tokio::test]
    async fn in_memory_a_record_that_is_not_held_is_not_the_stored_one() {
        let state = ProtoState::new();
        let none = state.stored_is("acme", 0, b"one").await;
        assert!(matches!(none, Ok(false)), "no tree at all");
        state.ingest("acme", b"one").await.unwrap();
        for (index, payload, want) in [
            (0, &b"one"[..], true),
            (0, b"two", false),
            (1, b"one", false),
        ] {
            let got = state.stored_is("acme", index, payload).await;
            assert!(matches!(got, Ok(same) if same == want), "index {index}");
        }
    }

    #[tokio::test]
    async fn two_partners_never_share_a_tree() {
        let state = ProtoState::new();
        state.ingest("acme", b"acme-record-1").await.unwrap();
        state.ingest("acme", b"acme-record-2").await.unwrap();
        state.ingest("globex", b"globex-record-1").await.unwrap();

        assert_eq!(state.len("acme"), 2);
        assert_eq!(state.len("globex"), 1);
        assert_eq!(state.total_len(), 3);
        assert_eq!(state.partner_count(), 2);
    }

    #[tokio::test]
    async fn a_partner_with_no_submissions_yet_has_an_empty_tree() {
        let state = ProtoState::new();
        state.ingest("acme", b"something").await.unwrap();
        assert_eq!(state.len("never-submitted"), 0);
        assert!(state.is_empty("never-submitted"));
    }

    #[tokio::test]
    async fn ingest_tracks_rate_and_starts_at_the_base_tier() {
        let state = ProtoState::new();
        state.ingest("acme", b"one").await.unwrap();
        let partners = state.partners.lock().unwrap();
        let entry = partners.get("acme").unwrap();
        assert_eq!(entry.alerted_tier, RateTier::Base);
        assert_eq!(entry.rate_window.len(), 1);
    }

    #[tokio::test]
    async fn ingest_advances_the_alerted_tier_once_the_rate_crosses_elevated() {
        let state = ProtoState::new();
        for _ in 0..rate_tier::ELEVATED_THRESHOLD_PER_HOUR {
            state.ingest("acme", b"x").await.unwrap();
        }
        let partners = state.partners.lock().unwrap();
        assert_eq!(
            partners.get("acme").unwrap().alerted_tier,
            RateTier::Elevated
        );
    }

    #[tokio::test]
    async fn deleting_one_partners_tree_never_touches_another_partners_data() {
        let state = ProtoState::new();
        state.ingest("acme", b"acme-record").await.unwrap();
        state.ingest("globex", b"globex-record").await.unwrap();

        let deleted = state.delete_partner_tree("acme").await;

        assert!(deleted);
        assert_eq!(state.len("acme"), 0);
        assert_eq!(
            state.len("globex"),
            1,
            "globex's tree must be completely untouched"
        );
    }
}
