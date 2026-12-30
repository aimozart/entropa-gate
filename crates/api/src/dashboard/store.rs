//! Firestore persistence for in-flight login codes -- `login_codes/{sha256(email)}`,
//! same one-time-reveal shape as a freshly issued key.

use serde_json::{json, Value};

const COLLECTION: &str = "login_codes";

fn doc_id(email: &str) -> String {
    hex::encode(blake3::hash(email.trim().to_lowercase().as_bytes()).as_bytes())
}

fn login_code_fields(code_hash: &str, slug: &str, created_at_secs: u64, attempts: u32) -> Value {
    json!({
        "fields": {
            "code_hash": {"stringValue": code_hash},
            "slug": {"stringValue": slug},
            "created_at": {"integerValue": created_at_secs.to_string()},
            "attempts": {"integerValue": attempts.to_string()},
        }
    })
}

/// One email's login-code document. A used, expired or exhausted code is cleared (empty `code_hash`), not deleted, so the
/// per-email count of new codes survives it.
#[derive(Clone)]
pub(crate) struct LoginCodeDoc {
    code_hash: String,
    slug: String,
    created_at_secs: u64,
    attempts: u32,
    /// New codes issued for this email since `window_start_secs`.
    issued_in_window: u32,
    window_start_secs: u64,
    /// The times of this email's failed guesses within the last [`FAIL_WINDOW_SECS`], oldest first.
    fail_times: Vec<u64>,
}

impl LoginCodeDoc {
    /// This email's failures still inside the window at `now` (a time ahead of `now` is kept: it counts until it is old).
    fn recent_fails(&self, now_secs: u64) -> Vec<u64> {
        self.fail_times
            .iter()
            .copied()
            .filter(|t| t.saturating_add(FAIL_WINDOW_SECS) > now_secs)
            .collect()
    }
    fn cleared(&self) -> Self {
        Self {
            code_hash: String::new(),
            slug: String::new(),
            attempts: 0,
            ..self.clone()
        }
    }
}

fn doc_fields(d: &LoginCodeDoc) -> Value {
    let mut v = login_code_fields(&d.code_hash, &d.slug, d.created_at_secs, d.attempts);
    v["fields"]["issued_in_window"] = json!({"integerValue": d.issued_in_window.to_string()});
    v["fields"]["window_start"] = json!({"integerValue": d.window_start_secs.to_string()});
    let times: Vec<String> = d.fail_times.iter().map(u64::to_string).collect();
    v["fields"]["fail_times"] = json!({"stringValue": times.join(",")});
    v
}

/// The failure times stored in a document: none when the field is missing (a document written before the field existed);
/// `None` when it holds anything but the writer's text (comma-separated numbers without leading zeros, at most
/// [`MAX_FAILS_PER_DAY`]): the document is then refused, never read as no failures.
fn parse_fail_times(f: &Value) -> Option<Vec<u64>> {
    let Some(v) = f.get("fail_times") else {
        return Some(Vec::new());
    };
    let text = v.get("stringValue")?.as_str()?;
    if text.is_empty() {
        return Some(Vec::new());
    }
    let times: Vec<u64> = text
        .split(',')
        .map(|t| {
            // exactly as the writer writes a number: digits, no leading zero (but "0" itself)
            let digits = !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
            if !digits || (t.len() > 1 && t.starts_with('0')) {
                return None;
            }
            t.parse().ok()
        })
        .collect::<Option<_>>()?;
    // the writer never keeps more than MAX_FAILS_PER_DAY
    (times.len() <= MAX_FAILS_PER_DAY).then_some(times)
}

/// A counter field: 0 when missing (a document written before it existed); `None` when present but not the writer's form
/// (an `integerValue` of decimal digits without leading zeros), so a damaged counter never reads as 0.
fn optional_integer<T: std::str::FromStr + Default>(f: &Value, name: &str) -> Option<T> {
    let Some(v) = f.get(name) else {
        return Some(T::default());
    };
    let text = v.get("integerValue")?.as_str()?;
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    if !digits || (text.len() > 1 && text.starts_with('0')) {
        return None;
    }
    text.parse().ok()
}

fn parse_login_code_fields(doc: &Value) -> Option<LoginCodeDoc> {
    let f = doc.get("fields")?;
    let code_hash = f
        .get("code_hash")?
        .get("stringValue")?
        .as_str()?
        .to_string();
    let slug = f.get("slug")?.get("stringValue")?.as_str()?.to_string();
    let created_at_secs = f
        .get("created_at")?
        .get("integerValue")?
        .as_str()?
        .parse()
        .ok()?;
    Some(LoginCodeDoc {
        code_hash,
        slug,
        created_at_secs,
        attempts: optional_integer(f, "attempts")?,
        issued_in_window: optional_integer(f, "issued_in_window")?,
        window_start_secs: optional_integer(f, "window_start")?,
        fail_times: parse_fail_times(f)?,
    })
}

/// The maximum number of wrong-code attempts before a code is invalidated
/// outright, regardless of TTL -- bounds brute-forcing the 6-digit space
/// within the 10-minute window.
const MAX_ATTEMPTS: u32 = 5;

/// New login codes per email per hour; with [`MAX_ATTEMPTS`], this bounds guesses per email per hour.
pub(crate) const MAX_CODES_PER_HOUR: u32 = 3;
const CODE_WINDOW_SECS: u64 = 3600;

/// Failed guesses per email in any [`FAIL_WINDOW_SECS`]; past it, every guess for that email is refused until the oldest
/// failure leaves the window.
pub(crate) const MAX_FAILS_PER_DAY: usize = 10;
/// The window of [`MAX_FAILS_PER_DAY`], in seconds.
pub(crate) const FAIL_WINDOW_SECS: u64 = 24 * 3600;

/// How many times a check or an issue re-reads after losing a race to another writer before it refuses.
const MAX_RACE_RETRIES: usize = 8;

/// Login-code documents with versioned writes: a write or delete applies only while the document is still at the version
/// that was read (`None`: only while it does not exist).
pub(crate) trait CodeDocs {
    async fn get(&self, id: &str) -> Result<Option<(LoginCodeDoc, String)>, ()>;
    async fn put_if(&self, id: &str, doc: &LoginCodeDoc, version: Option<&str>) -> bool;
    #[allow(dead_code)]
    async fn delete_if(&self, id: &str, version: &str) -> bool;
}

#[derive(Debug, PartialEq)]
pub(crate) enum CodeCheck {
    Correct(String),
    Wrong,
    NoCode,
}

/// Issues a new code for `email` unless it already had [`MAX_CODES_PER_HOUR`] this hour. The count and the code are
/// written together with a version precondition, so concurrent requests cannot exceed the limit.
pub(crate) async fn issue_login_code<D: CodeDocs>(
    docs: &D,
    email: &str,
    code_hash: &str,
    slug: &str,
    now_secs: u64,
) -> bool {
    let id = doc_id(email);
    for _ in 0..MAX_RACE_RETRIES {
        let Ok(current) = docs.get(&id).await else {
            return false;
        };
        let (issued, window_start, version) = match &current {
            Some((d, v)) if now_secs.saturating_sub(d.window_start_secs) < CODE_WINDOW_SECS => {
                (d.issued_in_window, d.window_start_secs, Some(v.as_str()))
            }
            Some((_, v)) => (0, now_secs, Some(v.as_str())),
            None => (0, now_secs, None),
        };
        if issued >= MAX_CODES_PER_HOUR {
            return false;
        }
        let doc = LoginCodeDoc {
            code_hash: code_hash.to_string(),
            slug: slug.to_string(),
            created_at_secs: now_secs,
            attempts: 0,
            issued_in_window: issued + 1,
            window_start_secs: window_start,
            // a new code never forgets the email's recent failures
            fail_times: current
                .as_ref()
                .map(|(d, _)| d.recent_fails(now_secs))
                .unwrap_or_default(),
        };
        if docs.put_if(&id, &doc, version).await {
            return true;
        }
    }
    false
}

/// Checks `code` against `email`'s code. A guess counts only once its attempt is recorded (or, when correct, the code is
/// cleared) by a write that applies only to the version that was read, so concurrent guesses cannot exceed
/// [`MAX_ATTEMPTS`] and a correct code is accepted once.
pub(crate) async fn check_login_code<D: CodeDocs>(
    docs: &D,
    email: &str,
    code: &str,
    now_secs: u64,
) -> CodeCheck {
    let id = doc_id(email);
    let code_hash = crate::admin::crypto::hash_key(code);
    for _ in 0..MAX_RACE_RETRIES {
        let Ok(Some((doc, version))) = docs.get(&id).await else {
            return CodeCheck::NoCode;
        };
        if doc.code_hash.is_empty() {
            return CodeCheck::NoCode;
        }
        // too many failures for this email in the window: every guess, even the right code, is refused unchecked
        let mut fails = doc.recent_fails(now_secs);
        if fails.len() >= MAX_FAILS_PER_DAY {
            return CodeCheck::NoCode;
        }
        if !super::auth::is_code_within_ttl(doc.created_at_secs, now_secs)
            || doc.attempts >= MAX_ATTEMPTS
        {
            let _ = docs.put_if(&id, &doc.cleared(), Some(&version)).await;
            return CodeCheck::NoCode;
        }
        let correct = crate::secret::secret_eq(code_hash.as_bytes(), doc.code_hash.as_bytes());
        if !correct {
            fails.push(now_secs);
        }
        let mut next = if correct || doc.attempts + 1 >= MAX_ATTEMPTS {
            doc.cleared()
        } else {
            LoginCodeDoc {
                attempts: doc.attempts + 1,
                ..doc.clone()
            }
        };
        next.fail_times = fails;
        if docs.put_if(&id, &next, Some(&version)).await {
            return if correct {
                CodeCheck::Correct(doc.slug)
            } else {
                CodeCheck::Wrong
            };
        }
    }
    CodeCheck::NoCode
}

/// The `login_codes` collection in Firestore, with `currentDocument` preconditions on every write.
struct FirestoreCodeDocs {
    client: reqwest::Client,
    token: String,
    base: String,
}

impl FirestoreCodeDocs {
    async fn connect() -> Option<Self> {
        let proj = crate::persistence::project()?;
        let client = reqwest::Client::new();
        let token = crate::persistence::access_token(&client).await?;
        Some(Self {
            base: format!("{}/{COLLECTION}", crate::persistence::base_url(&proj)),
            client,
            token,
        })
    }
}

impl CodeDocs for FirestoreCodeDocs {
    async fn get(&self, id: &str) -> Result<Option<(LoginCodeDoc, String)>, ()> {
        let resp = self
            .client
            .get(format!("{}/{id}", self.base))
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|_| ())?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(());
        }
        let doc: Value = resp.json().await.map_err(|_| ())?;
        let version = doc
            .get("updateTime")
            .and_then(Value::as_str)
            .ok_or(())?
            .to_string();
        Ok(Some((parse_login_code_fields(&doc).ok_or(())?, version)))
    }

    async fn put_if(&self, id: &str, doc: &LoginCodeDoc, version: Option<&str>) -> bool {
        let precondition = match version {
            Some(v) => ("currentDocument.updateTime", v.to_string()),
            None => ("currentDocument.exists", "false".to_string()),
        };
        self.client
            .patch(format!("{}/{id}", self.base))
            .query(&[precondition])
            .bearer_auth(&self.token)
            .json(&doc_fields(doc))
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
    }

    async fn delete_if(&self, id: &str, version: &str) -> bool {
        self.client
            .delete(format!("{}/{id}", self.base))
            .query(&[("currentDocument.updateTime", version)])
            .bearer_auth(&self.token)
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
    }
}

/// Issues and saves a new login code for `email` (see [`issue_login_code`]); false when the per-email limit is reached or
/// Firestore is unavailable.
pub(crate) async fn save_login_code(
    email: &str,
    code_hash: &str,
    slug: &str,
    created_at_secs: u64,
) -> bool {
    let Some(docs) = FirestoreCodeDocs::connect().await else {
        return false;
    };
    issue_login_code(&docs, email, code_hash, slug, created_at_secs).await
}

/// Checks `code` for `email` (see [`check_login_code`]); the slug for a correct, unused, unexpired code.
pub(crate) async fn verify_and_consume_login_code(
    email: &str,
    code: &str,
    now_secs: u64,
) -> Option<String> {
    let docs = FirestoreCodeDocs::connect().await?;
    match check_login_code(&docs, email, code, now_secs).await {
        CodeCheck::Correct(slug) => Some(slug),
        CodeCheck::Wrong | CodeCheck::NoCode => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_its_firestore_field_shape() {
        let fields = login_code_fields("hash123", "acme", 1_700_000_000, 2);
        let parsed = parse_login_code_fields(&fields).expect("should parse");
        assert_eq!(parsed.code_hash, "hash123");
        assert_eq!(parsed.slug, "acme");
        assert_eq!(parsed.created_at_secs, 1_700_000_000);
        assert_eq!(parsed.attempts, 2);
    }

    #[test]
    fn missing_attempts_field_defaults_to_zero() {
        let mut fields = login_code_fields("hash123", "acme", 1_700_000_000, 0);
        fields["fields"].as_object_mut().unwrap().remove("attempts");
        let parsed = parse_login_code_fields(&fields).expect("should parse");
        assert_eq!(parsed.attempts, 0);
    }

    #[test]
    fn rejects_a_document_missing_required_fields() {
        assert!(parse_login_code_fields(&serde_json::json!({"fields": {}})).is_none());
    }

    #[test]
    fn doc_id_is_deterministic_and_case_insensitive() {
        assert_eq!(doc_id("Person@Example.com"), doc_id("person@example.com"));
    }

    #[test]
    fn doc_id_differs_per_email() {
        assert_ne!(doc_id("alice@example.com"), doc_id("bob@example.com"));
    }
}

#[cfg(test)]
mod race_tests {
    //! The attempt limit holds under concurrent guesses, a code is used once, and new codes per email are limited.
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    /// An in-memory document store with Firestore's update-time preconditions; every call yields, so concurrent callers
    /// interleave.
    #[derive(Default, Clone)]
    struct MemDocs {
        docs: Arc<Mutex<HashMap<String, (LoginCodeDoc, u64)>>>,
        next_version: Arc<Mutex<u64>>,
    }

    impl CodeDocs for MemDocs {
        async fn get(&self, id: &str) -> Result<Option<(LoginCodeDoc, String)>, ()> {
            tokio::task::yield_now().await;
            Ok(self
                .docs
                .lock()
                .unwrap()
                .get(id)
                .map(|(d, v)| (d.clone(), v.to_string())))
        }
        async fn put_if(&self, id: &str, doc: &LoginCodeDoc, version: Option<&str>) -> bool {
            tokio::task::yield_now().await;
            let mut docs = self.docs.lock().unwrap();
            let current = docs.get(id).map(|(_, v)| v.to_string());
            if current.as_deref() != version {
                return false;
            }
            let mut n = self.next_version.lock().unwrap();
            *n += 1;
            docs.insert(id.to_string(), (doc.clone(), *n));
            true
        }
        async fn delete_if(&self, id: &str, version: &str) -> bool {
            tokio::task::yield_now().await;
            let mut docs = self.docs.lock().unwrap();
            if docs.get(id).map(|(_, v)| v.to_string()).as_deref() != Some(version) {
                return false;
            }
            docs.remove(id);
            true
        }
    }

    const EMAIL: &str = "user@example.com";
    const NOW: u64 = 1_000_000;

    async fn issued(docs: &MemDocs, code: &str) -> MemDocs {
        assert!(
            issue_login_code(
                docs,
                EMAIL,
                &crate::admin::crypto::hash_key(code),
                "acme",
                NOW
            )
            .await
        );
        docs.clone()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn r1_concurrent_wrong_guesses_get_no_more_checks_than_the_attempt_limit() {
        let docs = issued(&MemDocs::default(), "123456").await;
        let mut tasks = Vec::new();
        for i in 0..60 {
            let docs = docs.clone();
            tasks.push(tokio::spawn(async move {
                check_login_code(&docs, EMAIL, &format!("{:06}", 200_000 + i), NOW + 1).await
            }));
        }
        let mut checked = 0;
        for t in tasks {
            if matches!(t.await.unwrap(), CodeCheck::Wrong) {
                checked += 1;
            }
        }
        assert!(
            checked <= MAX_ATTEMPTS as usize,
            "{checked} guesses were checked"
        );
        assert_eq!(
            check_login_code(&docs, EMAIL, "123456", NOW + 1).await,
            CodeCheck::NoCode
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn r2_a_correct_code_is_accepted_exactly_once_under_concurrent_use() {
        let docs = issued(&MemDocs::default(), "123456").await;
        let mut tasks = Vec::new();
        for _ in 0..20 {
            let docs = docs.clone();
            tasks.push(tokio::spawn(async move {
                check_login_code(&docs, EMAIL, "123456", NOW + 1).await
            }));
        }
        let mut accepted = 0;
        for t in tasks {
            if let CodeCheck::Correct(slug) = t.await.unwrap() {
                assert_eq!(slug, "acme");
                accepted += 1;
            }
        }
        assert_eq!(accepted, 1);
    }

    #[tokio::test]
    async fn r3_after_the_attempt_limit_even_the_correct_code_is_refused() {
        let docs = issued(&MemDocs::default(), "123456").await;
        for i in 0..MAX_ATTEMPTS {
            assert_eq!(
                check_login_code(&docs, EMAIL, &format!("9{i:05}"), NOW + 1).await,
                CodeCheck::Wrong
            );
        }
        assert_eq!(
            check_login_code(&docs, EMAIL, "123456", NOW + 1).await,
            CodeCheck::NoCode
        );
    }

    #[tokio::test]
    async fn r4_new_codes_per_email_are_limited_per_hour() {
        let docs = MemDocs::default();
        let h = crate::admin::crypto::hash_key("123456");
        for _ in 0..MAX_CODES_PER_HOUR {
            assert!(issue_login_code(&docs, EMAIL, &h, "acme", NOW).await);
        }
        assert!(!issue_login_code(&docs, EMAIL, &h, "acme", NOW + 10).await);
        assert!(issue_login_code(&docs, "other@example.com", &h, "acme", NOW + 10).await);
        assert!(issue_login_code(&docs, EMAIL, &h, "acme", NOW + 3601).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn r5_concurrent_requests_cannot_issue_more_codes_than_the_limit() {
        let docs = MemDocs::default();
        let mut tasks = Vec::new();
        for _ in 0..30 {
            let docs = docs.clone();
            tasks.push(tokio::spawn(async move {
                issue_login_code(
                    &docs,
                    EMAIL,
                    &crate::admin::crypto::hash_key("123456"),
                    "acme",
                    NOW,
                )
                .await
            }));
        }
        let mut ok = 0;
        for t in tasks {
            if t.await.unwrap() {
                ok += 1;
            }
        }
        assert!(
            ok >= 1 && ok <= MAX_CODES_PER_HOUR as usize,
            "{ok} codes issued"
        );
    }

    #[tokio::test]
    async fn r6_an_expired_code_is_refused_and_removed() {
        let docs = issued(&MemDocs::default(), "123456").await;
        assert_eq!(
            check_login_code(&docs, EMAIL, "123456", NOW + 24 * 3600).await,
            CodeCheck::NoCode
        );
        assert!(docs
            .docs
            .lock()
            .unwrap()
            .get(&doc_id(EMAIL))
            .is_none_or(|(d, _)| d.code_hash.is_empty()));
    }

    /// Every guess an attacker gets checked (answered `Wrong`) when it asks for a new code whenever it may and guesses as
    /// often as it is let, every minute for two days.
    async fn attack_two_days(docs: &MemDocs) -> Vec<u64> {
        let h = crate::admin::crypto::hash_key("123456");
        let mut checked = Vec::new();
        let mut guess = 0u32;
        for minute in 0..2 * 24 * 60u64 {
            let t = NOW + minute * 60;
            let _ = issue_login_code(docs, EMAIL, &h, "acme", t).await;
            for _ in 0..6 {
                guess += 1;
                // never the right code
                if check_login_code(docs, EMAIL, &format!("{:06}", 200_000 + guess), t).await
                    == CodeCheck::Wrong
                {
                    checked.push(t);
                }
            }
        }
        checked
    }

    #[tokio::test]
    async fn r7_failed_guesses_per_email_are_at_most_ten_in_any_24_hours() {
        let checked = attack_two_days(&MemDocs::default()).await;
        assert!(!checked.is_empty());
        for (i, start) in checked.iter().enumerate() {
            let in_window = checked[i..]
                .iter()
                .take_while(|t| **t < start + FAIL_WINDOW_SECS)
                .count();
            assert!(
                in_window <= MAX_FAILS_PER_DAY,
                "{in_window} guesses were checked in the 24 hours from {start}; {} in two days",
                checked.len()
            );
        }
    }

    #[tokio::test]
    async fn r8_after_ten_failures_even_the_right_code_is_refused_until_the_oldest_leaves_the_window(
    ) {
        let docs = MemDocs::default();
        let h = crate::admin::crypto::hash_key("123456");
        let mut wrong = 0;
        for k in 0..2u64 {
            assert!(issue_login_code(&docs, EMAIL, &h, "acme", NOW + k).await);
            for g in 0..5u64 {
                let r = check_login_code(
                    &docs,
                    EMAIL,
                    &format!("{:06}", 300_000 + k * 10 + g),
                    NOW + k,
                )
                .await;
                assert_eq!(r, CodeCheck::Wrong);
                wrong += 1;
            }
        }
        assert_eq!(wrong, MAX_FAILS_PER_DAY);
        // a third code this hour is still issued, but the email is locked: the right code gets the answer a wrong one gets
        assert!(issue_login_code(&docs, EMAIL, &h, "acme", NOW + 2).await);
        assert_ne!(
            check_login_code(&docs, EMAIL, "123456", NOW + 3).await,
            CodeCheck::Correct("acme".into()),
            "a locked email accepted its right code"
        );
        // once the oldest failure is 24 hours old, a new code works again
        let later = NOW + FAIL_WINDOW_SECS + 1;
        assert!(issue_login_code(&docs, EMAIL, &h, "acme", later).await);
        assert_eq!(
            check_login_code(&docs, EMAIL, "123456", later).await,
            CodeCheck::Correct("acme".into())
        );
    }

    #[test]
    fn r9_the_failure_times_are_stored_with_the_code_and_survive_a_cleared_code() {
        let doc = LoginCodeDoc {
            code_hash: "hash123".into(),
            slug: "acme".into(),
            created_at_secs: NOW,
            attempts: 2,
            issued_in_window: 1,
            window_start_secs: NOW,
            fail_times: vec![NOW - 5, NOW - 1],
        };
        let back = parse_login_code_fields(&doc_fields(&doc)).expect("should parse");
        assert_eq!(back.fail_times, vec![NOW - 5, NOW - 1], "not stored");
        assert_eq!(doc.cleared().fail_times, vec![NOW - 5, NOW - 1]);
    }
}

#[cfg(test)]
mod code_doc_props {
    //! The login-code document reader: any stored document is read or refused, never a panic; the failure times survive the
    //! writer and the reader; the only failure-times text read is the writer's own; and no more failure times are read than
    //! the writer ever keeps. PR-time cases are few; set DLP_CASES for more.
    use super::*;
    use proptest::prelude::*;

    fn cases() -> u32 {
        std::env::var("DLP_CASES")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(10_000)
    }

    fn doc_with(times: &str) -> Value {
        let mut v = login_code_fields("hash123", "acme", 1_700_000_000, 1);
        v["fields"]["fail_times"] = json!({"stringValue": times});
        v
    }

    /// Text near the failure-times shape: numbers with leading zeros, signs and overflow, separators, spaces, and
    /// arbitrary characters, from none to many.
    fn near_times() -> impl Strategy<Value = String> {
        let token = prop_oneof![
            "[0-9]{1,5}",
            "0[0-9]{1,4}",
            "[+-][0-9]{1,4}",
            "[0-9]{20,24}",
            "[ ,]{0,2}",
            any::<String>(),
        ];
        proptest::collection::vec(token, 0..40).prop_map(|t| t.join(","))
    }

    fn json_value() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::from),
            any::<i64>().prop_map(Value::from),
            any::<String>().prop_map(Value::from),
        ];
        leaf.prop_recursive(3, 24, 4, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..4).prop_map(Value::from),
                proptest::collection::btree_map("[a-z_]{1,12}", inner, 0..4)
                    .prop_map(|m| Value::Object(m.into_iter().collect())),
            ]
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(cases()))]

        #[test]
        fn dlp1_any_stored_document_is_read_or_refused(v in json_value(), times in near_times()) {
            let _ = parse_login_code_fields(&v);
            let _ = parse_login_code_fields(&json!({"fields": v}));
            let _ = parse_login_code_fields(&doc_with(&times));
        }

        #[test]
        fn dlp2_failure_times_survive_the_writer_and_the_reader(
            times in proptest::collection::vec(any::<u64>(), 0..=MAX_FAILS_PER_DAY)
        ) {
            let doc = LoginCodeDoc {
                code_hash: "hash123".into(),
                slug: "acme".into(),
                created_at_secs: 1,
                attempts: 0,
                issued_in_window: 0,
                window_start_secs: 0,
                fail_times: times.clone(),
            };
            let back = parse_login_code_fields(&doc_fields(&doc)).expect("the writer's own document is read");
            prop_assert_eq!(back.fail_times, times);
        }

        #[test]
        fn dlp3_the_only_failure_times_text_read_is_the_writers_own(times in near_times()) {
            if let Some(d) = parse_login_code_fields(&doc_with(&times)) {
                let canonical: Vec<String> = d.fail_times.iter().map(u64::to_string).collect();
                prop_assert_eq!(times.clone(), canonical.join(","), "read but not the writer's form: {:?}", times);
            }
        }

        #[test]
        fn dlp4_no_more_failure_times_are_read_than_the_writer_keeps(
            times in prop_oneof![
                near_times(),
                proptest::collection::vec("[1-9][0-9]{0,9}", 0..30).prop_map(|t| t.join(",")),
            ]
        ) {
            if let Some(d) = parse_login_code_fields(&doc_with(&times)) {
                prop_assert!(d.fail_times.len() <= MAX_FAILS_PER_DAY, "{} failure times read", d.fail_times.len());
            }
        }
    }
}

/// A login-code document whose attempt or issue counters are present but not a whole number of the writer's form does not
/// read (the login is then refused), never read as 0, which would reset the guess and issue limits. A missing counter (a
/// document written before it existed) still reads as 0.
#[cfg(test)]
mod strict_counter_tests {
    use super::*;

    fn with(name: &str, value: Value) -> Value {
        let mut d = login_code_fields("h", "acme", 1_800_000_000, 2);
        d["fields"]["issued_in_window"] = json!({"integerValue": "1"});
        d["fields"]["window_start"] = json!({"integerValue": "1800000000"});
        d["fields"][name] = value;
        d
    }

    #[test]
    fn ds1_a_counter_that_is_present_but_malformed_does_not_read() {
        for name in ["attempts", "issued_in_window", "window_start"] {
            for bad in [
                json!({"integerValue": "abc"}),
                json!({"integerValue": "-1"}),
                json!({"integerValue": "01"}),
                json!({"integerValue": ""}),
                json!({"stringValue": "3"}),
                json!({"integerValue": 3}),
            ] {
                assert!(
                    parse_login_code_fields(&with(name, bad.clone())).is_none(),
                    "{name} = {bad} was read"
                );
            }
        }
    }

    #[test]
    fn ds2_a_missing_counter_still_reads_as_zero() {
        for name in ["attempts", "issued_in_window", "window_start"] {
            let mut d = with(name, json!(null));
            d["fields"].as_object_mut().unwrap().remove(name);
            assert!(
                parse_login_code_fields(&d).is_some(),
                "{name} missing was refused"
            );
        }
    }
}

/// For the fuzz target only (`cargo fuzz` sets this cfg): no other build has it.
#[cfg(fuzzing)]
#[doc(hidden)]
pub fn fuzz_reply(v: &serde_json::Value) {
    let _ = parse_login_code_fields(v);
    if let Some(f) = v.get("fields") {
        let _ = parse_fail_times(f);
    }
}
