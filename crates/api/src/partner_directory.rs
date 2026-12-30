//! Customer authentication for the ingest tier — looks up a bearer API key
//! against the existing Admin CRM's `partners/{slug}` registry
//! (`admin::store`), so a customer's identity comes from one real source of truth. Cached in memory
//! with a short TTL (same pattern as `persistence::token_is_still_fresh`)
//! rather than a live Firestore call on every submission.

use std::sync::Mutex;

use crate::admin::crypto::hash_key;
use crate::admin::model::PartnerRecord;
use crate::admin::store::try_list_partners;

/// Whether a cached partner list is still safe to serve without refreshing.
pub(crate) fn cache_is_fresh(last_refreshed_secs: u64, now_secs: u64, ttl_secs: u64) -> bool {
    now_secs < last_refreshed_secs + ttl_secs
}

/// Find the partner whose stored key hash matches the given raw API key.
/// Pure and independently testable -- the actual Firestore fetch/cache-TTL
/// logic lives in `PartnerDirectory` below.
pub(crate) fn find_by_raw_key<'a>(
    partners: &'a [PartnerRecord],
    raw_key: &str,
) -> Option<&'a PartnerRecord> {
    let target_hash = hash_key(raw_key);
    partners.iter().find(|p| p.api_key_hash == target_hash)
}

/// A registry list answer: its partners, or Err when it is not a successful document list (an error body must never read
/// as "no partners", which would reject every key). Firestore answers `{}` for an empty collection.
pub(crate) fn parse_partner_list(
    value: &serde_json::Value,
    status_ok: bool,
) -> Result<Vec<PartnerRecord>, ()> {
    if !status_ok || value.get("error").is_some() {
        return Err(());
    }
    let Some(docs) = value.get("documents") else {
        return Ok(Vec::new());
    };
    Ok(docs
        .as_array()
        .ok_or(())?
        .iter()
        .filter_map(|doc| {
            let name = doc.get("name")?.as_str()?;
            let slug = name.rsplit('/').next()?;
            crate::admin::store::fields_to_partner(slug, doc)
        })
        .collect())
}

/// The cache after a refresh attempt at `now_secs`: the fetched list, or on a failed fetch the previous list kept. Either
/// way the next attempt waits a TTL, so a registry outage is not a read per request.
fn next_cache(
    previous: Option<Cached>,
    fetched: Result<Vec<PartnerRecord>, ()>,
    now_secs: u64,
) -> Cached {
    let (partners, read) = match fetched {
        Ok(partners) => (partners, true),
        Err(()) => previous.map_or((Vec::new(), false), |c| (c.partners, c.read)),
    };
    Cached {
        partners,
        refreshed_at_secs: now_secs,
        read,
    }
}

pub trait PartnerDirectory: Send + Sync {
    fn authenticate(
        &self,
        raw_key: &str,
    ) -> impl std::future::Future<Output = Option<PartnerRecord>> + Send;
}

struct Cached {
    partners: Vec<PartnerRecord>,
    refreshed_at_secs: u64,
    /// Whether the list came from a successful read (false: every read so far failed, so it says nothing).
    read: bool,
}

const CACHE_TTL_SECS: u64 = 30;

/// The cache's own clock: monotonic seconds, so a wall clock that jumps or does not read never keeps a list for ever.
fn now_secs() -> u64 {
    crate::clock::mono_secs()
}

/// The real directory: Firestore-backed via the existing Admin CRM partner
/// registry, cached for `CACHE_TTL_SECS` so a burst of customer traffic
/// doesn't turn into a burst of Firestore reads.
pub struct CachedPartnerDirectory {
    cache: Mutex<Option<Cached>>,
    /// Held by the one registry read in flight.
    reading: tokio::sync::Mutex<()>,
}

impl Default for CachedPartnerDirectory {
    fn default() -> Self {
        Self {
            cache: Mutex::new(None),
            reading: tokio::sync::Mutex::new(()),
        }
    }
}

impl CachedPartnerDirectory {
    /// Whether the cached list is missing (`None`) or older than its TTL (`Some(true)`).
    fn stale(&self) -> Option<bool> {
        let guard = self.cache.lock().unwrap();
        guard
            .as_ref()
            .map(|cached| !cache_is_fresh(cached.refreshed_at_secs, now_secs(), CACHE_TTL_SECS))
    }

    /// Refresh the cached list when it is older than its TTL, one registry read at a time: while a read is in flight, a
    /// request with a list in the cache is answered from it, and one with none waits for that read instead of starting
    /// its own.
    async fn refresh(&self) {
        let reading = match self.stale() {
            Some(false) => return,
            Some(true) => match self.reading.try_lock() {
                Ok(g) => g,
                Err(_) => return,
            },
            None => self.reading.lock().await,
        };
        // another read may have ended while this one waited
        if self.stale() == Some(false) {
            return;
        }
        let fetched = try_list_partners().await;
        let mut guard = self.cache.lock().unwrap();
        let previous = guard.take();
        *guard = Some(next_cache(previous, fetched, now_secs()));
        drop(reading);
    }

    /// Whether the registry lists `slug`; `None` when the registry has never been read (unknown, not "no").
    pub(crate) async fn has_slug(&self, slug: &str) -> Option<bool> {
        self.refresh().await;
        let guard = self.cache.lock().unwrap();
        let cached = guard.as_ref().filter(|c| c.read)?;
        Some(cached.partners.iter().any(|p| p.slug == slug))
    }
}

impl PartnerDirectory for CachedPartnerDirectory {
    async fn authenticate(&self, raw_key: &str) -> Option<PartnerRecord> {
        self.refresh().await;
        let guard = self.cache.lock().unwrap();
        let partners = &guard.as_ref()?.partners;
        find_by_raw_key(partners, raw_key).cloned()
    }
}

/// An in-memory fake, for testing the ingest handler's auth without any
/// real Firestore calls -- mirrors `pubsub::FakePublisher`.
#[derive(Default)]
pub struct FakePartnerDirectory {
    pub partners: Vec<PartnerRecord>,
}

impl PartnerDirectory for FakePartnerDirectory {
    async fn authenticate(&self, raw_key: &str) -> Option<PartnerRecord> {
        find_by_raw_key(&self.partners, raw_key).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn partner(slug: &str, raw_key: &str) -> PartnerRecord {
        PartnerRecord {
            slug: slug.to_string(),
            display_name: slug.to_string(),
            email: String::new(),
            api_key_hash: hash_key(raw_key),
            notes: String::new(),
        }
    }

    #[test]
    fn cache_within_ttl_is_still_fresh() {
        assert!(cache_is_fresh(1_000, 1_010, 30));
    }

    #[test]
    fn cache_past_ttl_is_not_fresh() {
        assert!(!cache_is_fresh(1_000, 1_031, 30));
    }

    #[test]
    fn find_by_raw_key_matches_the_correct_partner() {
        let partners = vec![partner("alpha", "key-a"), partner("beta", "key-b")];
        let found = find_by_raw_key(&partners, "key-b").unwrap();
        assert_eq!(found.slug, "beta");
    }

    #[test]
    fn find_by_raw_key_returns_none_for_an_unknown_key() {
        let partners = vec![partner("alpha", "key-a")];
        assert!(find_by_raw_key(&partners, "not-a-real-key").is_none());
    }

    #[tokio::test]
    async fn fake_directory_authenticates_a_known_key() {
        let dir = FakePartnerDirectory {
            partners: vec![partner("alpha", "real-key")],
        };
        let result = dir.authenticate("real-key").await;
        assert_eq!(result.unwrap().slug, "alpha");
    }

    #[tokio::test]
    async fn fake_directory_rejects_an_unknown_key() {
        let dir = FakePartnerDirectory {
            partners: vec![partner("alpha", "real-key")],
        };
        assert!(dir.authenticate("wrong-key").await.is_none());
    }
}

#[cfg(test)]
mod refresh_tests {
    //! A failed refresh of the partner list keeps the previous list (no key is rejected because Firestore blinked), and is
    //! retried only after the TTL (no read per request while it is down).
    use super::*;

    fn partner(slug: &str, raw_key: &str) -> PartnerRecord {
        PartnerRecord {
            slug: slug.to_string(),
            display_name: slug.to_string(),
            email: String::new(),
            api_key_hash: hash_key(raw_key),
            notes: String::new(),
        }
    }

    #[test]
    fn d1_a_failed_refresh_keeps_the_previous_partners_and_waits_a_ttl() {
        let before = next_cache(None, Ok(vec![partner("alpha", "k")]), 1_000);
        let after = next_cache(Some(before), Err(()), 1_040);
        assert_eq!(after.partners.len(), 1);
        assert_eq!(after.partners[0].slug, "alpha");
        assert!(cache_is_fresh(
            after.refreshed_at_secs,
            1_041,
            CACHE_TTL_SECS
        ));
    }

    #[test]
    fn d2_a_successful_refresh_replaces_the_list() {
        let before = next_cache(None, Ok(vec![partner("alpha", "k")]), 1_000);
        let after = next_cache(Some(before), Ok(vec![]), 1_040);
        assert!(
            after.partners.is_empty(),
            "a key removed in the registry stops working"
        );
    }

    #[test]
    fn d3_a_failed_first_load_is_empty_and_retried_after_the_ttl() {
        let c = next_cache(None, Err(()), 1_000);
        assert!(c.partners.is_empty());
        assert!(!cache_is_fresh(
            c.refreshed_at_secs,
            1_000 + CACHE_TTL_SECS,
            CACHE_TTL_SECS
        ));
    }

    #[test]
    fn d4_a_registry_answer_that_is_not_a_document_list_is_a_failure_not_an_empty_registry() {
        assert!(parse_partner_list(&serde_json::json!({"error": {"code": 503}}), true).is_err());
        assert!(parse_partner_list(&serde_json::json!({}), false).is_err());
        assert_eq!(
            parse_partner_list(&serde_json::json!({}), true).map(|v| v.len()),
            Ok(0)
        );
    }
}

/// The partner cache ages by the monotonic clock: with a wall clock that does not read (time 0 for ever) a cached list
/// would never be refreshed, and a deleted partner's key would keep working until a restart.
#[cfg(test)]
mod clock_fail_closed_tests {
    use super::*;
    use crate::clock::test_clock;
    use crate::fake_firestore::FakeFirestore;

    #[tokio::test]
    async fn pd2_the_partner_cache_still_ages_while_the_wall_clock_does_not_read() {
        let f = FakeFirestore::start().await;
        f.db.lock().unwrap().docs.insert(
            "partners/acme".to_string(),
            serde_json::json!({
                "email": {"stringValue": "acme@example.test"},
                "api_key_hash": {"stringValue": hash_key("k-acme")},
            }),
        );
        test_clock::reset();
        test_clock::set_wall(Some(None));
        let d = CachedPartnerDirectory::default();
        let first = d.authenticate("k-acme").await.is_some();
        f.db.lock().unwrap().docs.remove("partners/acme");
        test_clock::advance(std::time::Duration::from_secs(CACHE_TTL_SECS + 1));
        let after = d.authenticate("k-acme").await.is_some();
        test_clock::reset();
        assert!(first, "the partner was not found at first");
        assert!(
            !after,
            "a deleted partner's key still works: the cache never aged"
        );
    }
}

/// One registry read at a time: requests that find the cache stale while a read is in flight do not start reads of their
/// own (an unauthenticated flood would otherwise turn every stale moment, and every slow registry answer, into one
/// registry read per request).
#[cfg(test)]
mod single_flight_tests {
    use super::*;
    use crate::fake_firestore::FakeFirestore;
    use std::sync::Arc;

    #[tokio::test]
    async fn pd1_concurrent_requests_on_a_cold_cache_make_one_registry_read() {
        let f = FakeFirestore::start().await;
        f.db.lock().unwrap().docs.insert(
            "partners/acme".to_string(),
            serde_json::json!({
                "email": {"stringValue": "acme@example.test"},
                "api_key_hash": {"stringValue": hash_key("k-acme")},
            }),
        );
        let gate = f.hold_partner_lists();
        let d = Arc::new(CachedPartnerDirectory::default());
        let tasks: Vec<_> = (0..20)
            .map(|_| {
                let d = d.clone();
                tokio::spawn(async move { d.authenticate("k-acme").await.is_some() })
            })
            .collect();
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let reads_while_held = f.db.lock().unwrap().partner_list_reads;
        gate.add_permits(1000);
        let mut found = 0;
        for t in tasks {
            found += usize::from(t.await.unwrap());
        }
        assert_eq!(found, 20, "a request did not find the partner");
        assert_eq!(
            reads_while_held, 1,
            "registry reads started while one was in flight"
        );
    }

    #[tokio::test]
    async fn pd1b_while_a_refresh_is_in_flight_requests_are_answered_from_the_previous_list() {
        let f = FakeFirestore::start().await;
        f.db.lock().unwrap().docs.insert(
            "partners/acme".to_string(),
            serde_json::json!({
                "email": {"stringValue": "acme@example.test"},
                "api_key_hash": {"stringValue": hash_key("k-acme")},
            }),
        );
        let d = Arc::new(CachedPartnerDirectory::default());
        assert!(d.authenticate("k-acme").await.is_some());
        crate::clock::test_clock::advance(std::time::Duration::from_secs(CACHE_TTL_SECS + 1));
        let gate = f.hold_partner_lists();
        let tasks: Vec<_> = (0..20)
            .map(|_| {
                let d = d.clone();
                tokio::spawn(async move { d.authenticate("k-acme").await.is_some() })
            })
            .collect();
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let reads_while_held = f.db.lock().unwrap().partner_list_reads;
        let answered_while_held = tasks.iter().filter(|t| t.is_finished()).count();
        gate.add_permits(1000);
        for t in tasks {
            let _ = t.await;
        }
        crate::clock::test_clock::reset();
        assert_eq!(
            reads_while_held, 2,
            "registry reads started while one was in flight"
        );
        assert!(
            answered_while_held >= 19,
            "only {answered_while_held} of 20 requests were answered while the refresh was held"
        );
    }
}

/// For the fuzz target only (`cargo fuzz` sets this cfg): no other build has it.
#[cfg(fuzzing)]
#[doc(hidden)]
pub fn fuzz_reply(v: &serde_json::Value) {
    let _ = parse_partner_list(v, true);
}
