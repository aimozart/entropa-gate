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

struct LoginCodeDoc {
    code_hash: String,
    slug: String,
    created_at_secs: u64,
    attempts: u32,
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
    let attempts = f
        .get("attempts")
        .and_then(|v| v.get("integerValue"))
        .and_then(|v| v.as_str())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    Some(LoginCodeDoc {
        code_hash,
        slug,
        created_at_secs,
        attempts,
    })
}

/// The maximum number of wrong-code attempts before a code is invalidated
/// outright, regardless of TTL -- bounds brute-forcing the 6-digit space
/// within the 10-minute window.
const MAX_ATTEMPTS: u32 = 5;

pub(crate) async fn save_login_code(
    email: &str,
    code_hash: &str,
    slug: &str,
    created_at_secs: u64,
) -> bool {
    let Some(proj) = crate::persistence::project() else {
        return false;
    };
    let client = reqwest::Client::new();
    let Some(token) = crate::persistence::access_token(&client).await else {
        return false;
    };
    let url = format!(
        "{}/{COLLECTION}/{}",
        crate::persistence::base_url(&proj),
        doc_id(email)
    );
    client
        .patch(&url)
        .bearer_auth(token)
        .header("Content-Type", "application/json")
        .json(&login_code_fields(code_hash, slug, created_at_secs, 0))
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

/// Checks `code` against the stored code for `email`. On a correct code,
/// deletes the doc (one-time use) and returns the slug. On a wrong code,
/// increments the attempt counter (deleting the doc outright once
/// `MAX_ATTEMPTS` is reached) and returns `None`.
pub(crate) async fn verify_and_consume_login_code(
    email: &str,
    code: &str,
    now_secs: u64,
) -> Option<String> {
    let proj = crate::persistence::project()?;
    let client = reqwest::Client::new();
    let token = crate::persistence::access_token(&client).await?;
    let url = format!(
        "{}/{COLLECTION}/{}",
        crate::persistence::base_url(&proj),
        doc_id(email)
    );
    let resp = client.get(&url).bearer_auth(&token).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let doc: Value = resp.json().await.ok()?;
    let parsed = parse_login_code_fields(&doc)?;

    if !super::auth::is_code_within_ttl(parsed.created_at_secs, now_secs) {
        let _ = client.delete(&url).bearer_auth(&token).send().await;
        return None;
    }

    let code_hash = crate::admin::crypto::hash_key(code);
    if code_hash == parsed.code_hash {
        let _ = client.delete(&url).bearer_auth(&token).send().await;
        return Some(parsed.slug);
    }

    if parsed.attempts + 1 >= MAX_ATTEMPTS {
        let _ = client.delete(&url).bearer_auth(&token).send().await;
    } else {
        let _ = client
            .patch(&url)
            .bearer_auth(&token)
            .header("Content-Type", "application/json")
            .json(&login_code_fields(
                &parsed.code_hash,
                &parsed.slug,
                parsed.created_at_secs,
                parsed.attempts + 1,
            ))
            .send()
            .await;
    }
    None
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
}
