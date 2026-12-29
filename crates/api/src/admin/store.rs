//! Firestore persistence for `partners/{slug}` documents.

use serde_json::{json, Value};

use crate::persistence::{access_token, base_url, project};

use super::model::PartnerRecord;

const COLLECTION: &str = "partners";

fn partner_to_fields(p: &PartnerRecord) -> Value {
    json!({
        "fields": {
            "display_name": {"stringValue": p.display_name},
            "email": {"stringValue": p.email},
            "api_key_hash": {"stringValue": p.api_key_hash},
            "notes": {"stringValue": p.notes},
        }
    })
}

pub(crate) fn fields_to_partner(slug: &str, doc: &Value) -> Option<PartnerRecord> {
    let f = doc.get("fields")?;
    let get_str = |k: &str| -> String {
        f.get(k)
            .and_then(|v| v.get("stringValue"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    Some(PartnerRecord {
        slug: slug.to_string(),
        display_name: get_str("display_name"),
        email: get_str("email"),
        api_key_hash: get_str("api_key_hash"),
        notes: get_str("notes"),
    })
}

/// Every partner in the registry, or an empty list when it cannot be read (see [`try_list_partners`] to tell the two
/// apart).
pub(crate) async fn list_partners() -> Vec<PartnerRecord> {
    try_list_partners().await.unwrap_or_default()
}

/// Every partner in the registry, every page of it; Err when the registry could not be read (no token, a network error, a
/// non-success answer or one that is not a document list, on any page). With no GCP project configured, the registry is
/// empty.
pub(crate) async fn try_list_partners() -> Result<Vec<PartnerRecord>, ()> {
    let Some(proj) = project() else {
        return Ok(Vec::new());
    };
    let client = reqwest::Client::new();
    let token = access_token(&client).await.ok_or(())?;
    let mut partners = Vec::new();
    let mut page_token: Option<String> = None;
    // every page: a partner left out would start with an empty tree
    for _ in 0..MAX_PARTNER_PAGES {
        let mut url = format!("{}/{COLLECTION}?pageSize=300", base_url(&proj));
        if let Some(pt) = &page_token {
            url.push_str(&format!("&pageToken={pt}"));
        }
        let resp = client
            .get(&url)
            .bearer_auth(&token)
            .timeout(std::time::Duration::from_secs(15))
            .send()
            .await
            .map_err(|_| ())?;
        let status_ok = resp.status().is_success();
        let value = resp.json::<Value>().await.map_err(|_| ())?;
        partners.extend(crate::partner_directory::parse_partner_list(
            &value, status_ok,
        )?);
        page_token = value
            .get("nextPageToken")
            .and_then(|t| t.as_str())
            .map(String::from);
        if page_token.is_none() {
            return Ok(partners);
        }
    }
    Err(())
}

/// Pages of the partner registry read at most (300 partners a page).
const MAX_PARTNER_PAGES: usize = 1000;

pub(crate) async fn get_partner(slug: &str) -> Option<PartnerRecord> {
    Some(get_partner_account(slug).await?.0)
}

/// A partner record and its account id: random, written once when the partner is created, so that a later partner with
/// the same slug is another account. Empty for a record made before there was one.
pub(crate) async fn get_partner_account(slug: &str) -> Option<(PartnerRecord, String)> {
    let doc = read_partner(slug).await?;
    let account = doc["fields"]["account_id"]["stringValue"]
        .as_str()
        .unwrap_or("")
        .to_string();
    Some((fields_to_partner(slug, &doc)?, account))
}

/// The version of a partner record as it was read: [`save_partner`] writes over that version only.
pub(crate) struct Version(String);

/// A partner record and its version, for a caller that will rewrite it.
pub(crate) async fn get_partner_to_change(slug: &str) -> Option<(PartnerRecord, Version)> {
    let doc = read_partner(slug).await?;
    let version = Version(doc["updateTime"].as_str()?.to_string());
    Some((fields_to_partner(slug, &doc)?, version))
}

/// The stored document of a partner.
async fn read_partner(slug: &str) -> Option<Value> {
    let proj = project()?;
    let client = reqwest::Client::new();
    let token = access_token(&client).await?;
    let url = format!("{}/{COLLECTION}/{slug}", base_url(&proj));
    let resp = client.get(&url).bearer_auth(&token).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json().await.ok()
}

/// A simple linear scan over `list_partners()` -- fine at current scale,
/// same posture as `partner_directory`'s existing full-list-then-filter
/// approach. Case-insensitive since email addresses are.
pub(crate) async fn find_partner_by_email(email: &str) -> Option<PartnerRecord> {
    let needle = email.trim().to_lowercase();
    // a blank email names nobody, even a partner stored without one
    if needle.is_empty() {
        return None;
    }
    list_partners()
        .await
        .into_iter()
        .find(|p| p.email.trim().to_lowercase() == needle)
}

/// Issues a fresh key for `slug`, overwriting the old key's hash so it
/// stops authenticating immediately. Shared by the admin panel's own
/// regenerate endpoint and the customer dashboard's, so both go through
/// one implementation.
pub(crate) async fn regenerate_key_for(slug: &str) -> Option<(PartnerRecord, String)> {
    let (mut p, version) = get_partner_to_change(slug).await?;
    let raw_key = super::crypto::generate_key();
    p.api_key_hash = super::crypto::hash_key(&raw_key);
    if !save_partner(&p, &version).await {
        return None;
    }
    Some((p, raw_key))
}

/// Deletes a partner's account record entirely -- real, permanent removal of their
/// PII (email, display name, API key hash, notes). Used by the
/// account-cancellation wipe (the owner's explicit call, 2026-08-26). Distinct from
/// the partner's attestation *tree* (`transparency_persistence::delete_all_records`
/// / `ProtoState::delete_partner_tree`) -- this only removes the account record.
pub(crate) async fn delete_partner(slug: &str) -> bool {
    let Some(proj) = project() else { return false };
    let client = reqwest::Client::new();
    let Some(token) = access_token(&client).await else {
        return false;
    };
    let url = format!("{}/{COLLECTION}/{slug}", base_url(&proj));
    client
        .delete(&url)
        .bearer_auth(token)
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

pub(crate) enum Created {
    Done,
    /// The slug is another partner's: nothing was written.
    Exists,
    Failed,
}

/// Write a new partner, only if no record has its slug.
pub(crate) async fn create_partner(p: &PartnerRecord) -> Created {
    let account = {
        use rand::RngCore;
        let mut id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut id);
        hex::encode(id)
    };
    let mut body = partner_to_fields(p);
    body["fields"]["account_id"] = json!({"stringValue": account});
    let Some(proj) = project() else {
        return Created::Failed;
    };
    let client = reqwest::Client::new();
    let Some(token) = access_token(&client).await else {
        return Created::Failed;
    };
    let url = format!("{}/{COLLECTION}/{}", base_url(&proj), p.slug);
    let written = client
        .patch(&url)
        .query(&[("currentDocument.exists", "false")])
        .bearer_auth(token)
        .header("Content-Type", "application/json")
        .json(&body)
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false);
    if written {
        Created::Done
    } else if get_partner(&p.slug).await.is_some() {
        Created::Exists
    } else {
        Created::Failed
    }
}

/// Rewrite a partner's own fields; its account id stays as it is. The record must still be the version that was read: one that
/// was deleted, made again for another partner or changed meanwhile is left alone, and the answer is false.
pub(crate) async fn save_partner(p: &PartnerRecord, version: &Version) -> bool {
    let Some(proj) = project() else { return false };
    let client = reqwest::Client::new();
    let Some(token) = access_token(&client).await else {
        return false;
    };
    let url = format!("{}/{COLLECTION}/{}", base_url(&proj), p.slug);
    client
        .patch(&url)
        .query(
            &["display_name", "email", "api_key_hash", "notes"]
                .map(|f| ("updateMask.fieldPaths", f)),
        )
        .query(&[("currentDocument.updateTime", &version.0)])
        .bearer_auth(token)
        .header("Content-Type", "application/json")
        .json(&partner_to_fields(p))
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

pub(crate) fn partner_json(p: &PartnerRecord) -> Value {
    json!({
        "slug": p.slug,
        "display_name": p.display_name,
        "email": p.email,
        "notes": p.notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> PartnerRecord {
        PartnerRecord {
            slug: "acme".into(),
            display_name: "Acme".into(),
            email: "a@example.com".into(),
            api_key_hash: "hash".into(),
            notes: "n".into(),
        }
    }

    #[test]
    fn stored_partner_fields_carry_no_stripe_or_billing_keys() {
        let doc = partner_to_fields(&sample()).to_string();
        for banned in ["stripe", "billing"] {
            assert!(
                !doc.contains(banned),
                "stored document still has {banned}: {doc}"
            );
        }
    }

    #[test]
    fn the_admin_json_carries_no_stripe_or_billing_keys() {
        let doc = partner_json(&sample()).to_string();
        for banned in ["stripe", "billing"] {
            assert!(
                !doc.contains(banned),
                "admin json still has {banned}: {doc}"
            );
        }
    }

    /// Existing Firestore documents still contain the old fields: reading must ignore them.
    #[test]
    fn an_old_stored_document_with_stripe_fields_still_reads() {
        let old = json!({"fields": {
            "display_name": {"stringValue": "Acme"},
            "email": {"stringValue": "a@example.com"},
            "api_key_hash": {"stringValue": "hash"},
            "stripe_customer_id": {"stringValue": "cus_old"},
            "stripe_subscription_id": {"stringValue": "sub_old"},
            "billing_status": {"stringValue": "past_due"},
            "notes": {"stringValue": "n"},
        }});
        let p = fields_to_partner("acme", &old).expect("old document must still parse");
        assert_eq!(p.slug, "acme");
        assert_eq!(p.display_name, "Acme");
        assert_eq!(p.api_key_hash, "hash");
        assert_eq!(p.notes, "n");
    }
}

/// A blank login email never matches a partner, even one whose stored email is empty.
#[cfg(test)]
mod blank_email_tests {
    use super::*;
    use crate::fake_firestore::FakeFirestore;

    #[tokio::test]
    async fn le1_a_blank_email_matches_no_partner() {
        let f = FakeFirestore::start().await;
        f.db.lock().unwrap().docs.insert(
            "partners/acme".to_string(),
            serde_json::json!({"email": {"stringValue": ""}}),
        );
        for blank in ["", "   ", "\t"] {
            assert!(
                find_partner_by_email(blank).await.is_none(),
                "{blank:?} matched a partner"
            );
        }
    }
}
