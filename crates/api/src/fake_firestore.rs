//! Test builds only: a loopback stand-in for the Firestore REST calls this crate makes (list a collection in pages, read,
//! write with an optional `currentDocument.exists=false` precondition, delete), with switches that make the partner list or
//! a page of records fail. Writes without the precondition replace the document, as Firestore's own PATCH does. A
//! `documents:commit` applies all its writes or none: any write's `currentDocument.exists=false` precondition that fails
//! refuses the whole commit.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::Router;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::persistence::test_firestore::{self, Fake};

const PREFIX: &str = "/v1/projects/p/databases/(default)/documents/";

pub(crate) struct Db {
    /// Document path below `.../documents/` -> its `fields` object.
    pub(crate) docs: BTreeMap<String, Value>,
    /// The partner list answers 500.
    pub(crate) fail_partner_list: bool,
    /// A records list answers 500 from this page on (0 = the first page).
    pub(crate) fail_records_page: Option<usize>,
    /// Documents per page of a list.
    pub(crate) page_size: usize,
    /// While set, every write is held: the fake signals the first notify when one arrives and applies it only after the
    /// second is notified.
    pub(crate) hold_writes: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    /// Reads of the partner list so far.
    pub(crate) partner_list_reads: usize,
    /// While set, another writer wins every create-only write of a record: a different record is stored at its index first.
    pub(crate) steal_record_writes: bool,
    /// While set, every read of the partner list waits for a permit (none until the test adds them).
    pub(crate) hold_partner_lists: Option<Arc<tokio::sync::Semaphore>>,
    /// This many next writes of a record (alone or in a commit) answer 500 and store nothing.
    pub(crate) fail_record_writes: usize,
}

pub(crate) struct FakeFirestore {
    pub(crate) db: Arc<Mutex<Db>>,
    base: String,
    task: tokio::task::JoinHandle<()>,
}

impl FakeFirestore {
    /// Start on loopback and route this thread's Firestore calls to it (project `p`, a fake token).
    pub(crate) async fn start() -> Self {
        let db = Arc::new(Mutex::new(Db {
            docs: BTreeMap::new(),
            fail_partner_list: false,
            fail_records_page: None,
            page_size: 2,
            hold_writes: None,
            partner_list_reads: 0,
            steal_record_writes: false,
            hold_partner_lists: None,
            fail_record_writes: 0,
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new().fallback(handle).with_state(db.clone());
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let f = FakeFirestore { db, base, task };
        f.token(true);
        f
    }

    /// Whether a token can be had.
    pub(crate) fn token(&self, ok: bool) {
        test_firestore::set(Some(Fake {
            base: self.base.clone(),
            project: "p".to_string(),
            token: ok,
        }));
    }

    pub(crate) fn put_partner(&self, slug: &str) {
        self.db.lock().unwrap().docs.insert(
            format!("partners/{slug}"),
            json!({
                "display_name": {"stringValue": slug},
                "email": {"stringValue": format!("{slug}@example.test")},
                "api_key_hash": {"stringValue": "00"},
                "notes": {"stringValue": ""},
            }),
        );
    }

    pub(crate) fn put_record(&self, epoch: &str, slug: &str, index: usize, record: &[u8], ts: u64) {
        self.db.lock().unwrap().docs.insert(
            records_doc(epoch, slug, index),
            json!({
                "index": {"integerValue": index.to_string()},
                "record_hex": {"stringValue": hex::encode(record)},
                "submitted_at": {"integerValue": ts.to_string()},
            }),
        );
    }

    /// Hold every write from now on; returns (a write arrived, let it through).
    pub(crate) fn hold_writes(&self) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let pair = (
            Arc::new(tokio::sync::Notify::new()),
            Arc::new(tokio::sync::Notify::new()),
        );
        self.db.lock().unwrap().hold_writes = Some(pair.clone());
        pair
    }

    /// Hold every read of the partner list until permits are added to the returned semaphore.
    pub(crate) fn hold_partner_lists(&self) -> Arc<tokio::sync::Semaphore> {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        self.db.lock().unwrap().hold_partner_lists = Some(gate.clone());
        gate
    }

    /// How many records are stored for `slug`.
    pub(crate) fn record_count(&self, epoch: &str, slug: &str) -> usize {
        let prefix = format!("transparency_log/{epoch}/partners/{slug}/records/");
        let db = self.db.lock().unwrap();
        db.docs.keys().filter(|k| k.starts_with(&prefix)).count()
    }

    /// A stored record as (bytes, submission time), if any.
    pub(crate) fn record(&self, epoch: &str, slug: &str, index: usize) -> Option<(Vec<u8>, u64)> {
        let db = self.db.lock().unwrap();
        let f = db.docs.get(&records_doc(epoch, slug, index))?;
        let bytes = hex::decode(f["record_hex"]["stringValue"].as_str()?).ok()?;
        let ts = f["submitted_at"]["integerValue"].as_str()?.parse().ok()?;
        Some((bytes, ts))
    }
}

impl Drop for FakeFirestore {
    fn drop(&mut self) {
        test_firestore::set(None);
        self.task.abort();
    }
}

pub(crate) fn records_doc(epoch: &str, slug: &str, index: usize) -> String {
    format!("transparency_log/{epoch}/partners/{slug}/records/{index}")
}

fn full_name(path: &str) -> String {
    format!("projects/p/databases/(default)/documents/{path}")
}

fn index_of(fields: &Value) -> u64 {
    fields["index"]["integerValue"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .unwrap_or(u64::MAX)
}

/// A stored document's version, as `updateTime`: it changes exactly when the fields do.
fn version_of(fields: &Value) -> String {
    blake3::hash(fields.to_string().as_bytes())
        .to_hex()
        .to_string()
}

async fn handle(
    State(db): State<Arc<Mutex<Db>>>,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> axum::response::Response {
    let path = uri.path().replace("%28", "(").replace("%29", ")");
    if method == Method::POST && path == format!("{}:commit", PREFIX.trim_end_matches('/')) {
        return commit(&db, &body);
    }
    let Some(rest) = path.strip_prefix(PREFIX) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let rest = rest.to_string();
    let query = uri.query().unwrap_or("").to_string();
    if method == Method::PATCH {
        let hold = db.lock().unwrap().hold_writes.clone();
        if let Some((seen, release)) = hold {
            seen.notify_one();
            release.notified().await;
        }
    }
    if method == Method::GET && rest == "partners" {
        let hold = {
            let mut d = db.lock().unwrap();
            d.partner_list_reads += 1;
            d.hold_partner_lists.clone()
        };
        if let Some(gate) = hold {
            if let Ok(permit) = gate.acquire().await {
                permit.forget();
            }
        }
    }
    let mut db = db.lock().unwrap();
    let collection = rest.split('/').count() % 2 == 1;
    if method == Method::GET && collection {
        if rest == "partners" && db.fail_partner_list {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        let mut docs: Vec<(&String, &Value)> = db
            .docs
            .iter()
            .filter(|(k, _)| {
                k.strip_prefix(&format!("{rest}/"))
                    .is_some_and(|tail| !tail.contains('/'))
            })
            .collect();
        if query.contains("orderBy=index") {
            docs.sort_by_key(|(_, f)| index_of(f));
        }
        let offset: usize = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("pageToken="))
            .and_then(|t| t.parse().ok())
            .unwrap_or(0);
        let page = offset / db.page_size.max(1);
        if rest.ends_with("/records") && db.fail_records_page.is_some_and(|n| page >= n) {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        let end = (offset + db.page_size).min(docs.len());
        let out: Vec<Value> = docs
            .get(offset..end)
            .unwrap_or_default()
            .iter()
            .map(|(k, f)| json!({"name": full_name(k), "fields": f}))
            .collect();
        let mut v = json!({});
        if !out.is_empty() {
            v["documents"] = json!(out);
        }
        if end < docs.len() {
            v["nextPageToken"] = json!(end.to_string());
        }
        return axum::Json(v).into_response();
    }
    match method {
        Method::GET => match db.docs.get(&rest) {
            Some(f) => axum::Json(
                json!({"name": full_name(&rest), "fields": f, "updateTime": version_of(f)}),
            )
            .into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        },
        Method::PATCH => {
            if rest.contains("/records/") && db.fail_record_writes > 0 {
                db.fail_record_writes -= 1;
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            let create_only = query.contains("currentDocument.exists=false");
            if create_only && db.steal_record_writes && rest.contains("/records/") {
                let index = rest.rsplit('/').next().unwrap_or("0").to_string();
                db.docs.entry(rest.clone()).or_insert_with(|| {
                    json!({
                        "index": {"integerValue": index},
                        "record_hex": {"stringValue": hex::encode(b"another writer")},
                        "submitted_at": {"integerValue": "1"},
                    })
                });
            }
            if create_only && db.docs.contains_key(&rest) {
                return (
                    StatusCode::CONFLICT,
                    axum::Json(json!({"error": {"code": 409, "status": "ALREADY_EXISTS"}})),
                )
                    .into_response();
            }
            // the version precondition of a compare-and-set write: the document must still be the one that was read
            let wanted = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("currentDocument.updateTime="));
            if wanted.is_some_and(|w| db.docs.get(&rest).map(version_of).as_deref() != Some(w)) {
                return StatusCode::PRECONDITION_FAILED.into_response();
            }
            let Ok(v) = serde_json::from_slice::<Value>(&body) else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            let mut fields = v["fields"].clone();
            // with an update mask only the named fields are rewritten and the others stay
            let mask: Vec<&str> = query
                .split('&')
                .filter_map(|kv| kv.strip_prefix("updateMask.fieldPaths="))
                .collect();
            if !mask.is_empty() {
                let mut kept = db.docs.get(&rest).cloned().unwrap_or_else(|| json!({}));
                for name in mask {
                    kept[name] = fields[name].clone();
                }
                fields = kept;
            }
            db.docs.insert(rest.clone(), fields.clone());
            axum::Json(json!({"name": full_name(&rest), "fields": fields})).into_response()
        }
        Method::DELETE => {
            db.docs.remove(&rest);
            axum::Json(json!({})).into_response()
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

/// `documents:commit`: every write is an `update` with its full `name`, optionally with `currentDocument.exists: false`;
/// all are applied, or none when any precondition fails (409) or a record write is set to fail (500).
fn commit(db: &Arc<Mutex<Db>>, body: &[u8]) -> axum::response::Response {
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let full = full_name("");
    let mut writes = Vec::new();
    for w in v["writes"].as_array().cloned().unwrap_or_default() {
        let Some(path) = w["update"]["name"]
            .as_str()
            .and_then(|n| n.strip_prefix(&full))
        else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let create_only = w["currentDocument"]["exists"] == json!(false);
        writes.push((path.to_string(), w["update"]["fields"].clone(), create_only));
    }
    let mut db = db.lock().unwrap();
    if db.fail_record_writes > 0 && writes.iter().any(|(p, _, _)| p.contains("/records/")) {
        db.fail_record_writes -= 1;
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    if writes.iter().any(|(p, _, c)| *c && db.docs.contains_key(p)) {
        return (
            StatusCode::CONFLICT,
            axum::Json(json!({"error": {"code": 409, "status": "ALREADY_EXISTS"}})),
        )
            .into_response();
    }
    for (p, f, _) in writes {
        db.docs.insert(p, f);
    }
    axum::Json(json!({"writeResults": []})).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_fake_answers_the_partner_list_and_records() {
        let f = FakeFirestore::start().await;
        f.put_partner("acme");
        f.put_record("e", "acme", 0, b"r0", 7);
        let partners = crate::admin::store::try_list_partners().await.unwrap();
        assert_eq!(partners.len(), 1);
        assert_eq!(partners[0].slug, "acme");
        let records = crate::transparency_persistence::load_all_records("e", "acme")
            .await
            .unwrap();
        assert_eq!(records, vec![(b"r0".to_vec(), 7)]);
        assert_eq!(f.record("e", "acme", 0), Some((b"r0".to_vec(), 7)));
    }

    #[tokio::test]
    async fn a_commit_applies_all_its_writes_or_none() {
        let f = FakeFirestore::start().await;
        let url = format!(
            "{}/v1/projects/p/databases/(default)/documents:commit",
            f.base
        );
        let write = |path: &str| {
            json!({"update": {"name": full_name(path), "fields": {"x": {"stringValue": path}}},
                   "currentDocument": {"exists": false}})
        };
        let c = reqwest::Client::new();
        let ok = c
            .post(&url)
            .json(&json!({"writes": [write("a/1"), write("b/1")]}))
            .send()
            .await
            .unwrap();
        assert!(ok.status().is_success());
        let refused = c
            .post(&url)
            .json(&json!({"writes": [write("a/2"), write("b/1")]}))
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), StatusCode::CONFLICT);
        let docs =
            f.db.lock()
                .unwrap()
                .docs
                .keys()
                .cloned()
                .collect::<Vec<_>>();
        assert_eq!(docs, ["a/1", "b/1"], "a refused commit wrote something");
    }
}
