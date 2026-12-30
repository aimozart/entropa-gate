//! Pub/Sub push delivery for the sequencer — the mechanism that actually
//! lets `entropa-transparency` scale horizontally on Cloud Run. The prior
//! design ran an internal `tokio::spawn`'d pull loop inside one long-running
//! process; Cloud Run's autoscaler has no visibility into that loop, so
//! raising `max-instances` alone would never actually add capacity under
//! load. Push delivery makes each message a real incoming HTTP request,
//! which is the signal Cloud Run's autoscaler responds to.
//!
//! Pub/Sub's per-key ordering keeps one message per customer outstanding at a
//! time, but it does not send a customer's messages to one instance, and each
//! instance keeps its own copy of the customer's tree. What keeps two instances
//! consistent is the store: a record is created once at its index before it
//! joins a tree, and an instance that finds its next index taken reloads the
//! tree and takes the next one (see `ProtoState::ingest`).
//!
//! Authentication is a shared-secret query-string token rather than full
//! Pub/Sub OIDC-JWT verification (Google's own documented alternative for a
//! push endpoint that isn't otherwise IAM-protected) — this service stays
//! `--allow-unauthenticated` overall since it also serves public reads
//! (`/api/receipt`, `/api/chain`), so gating the whole service behind IAM
//! isn't an option; the token is known only to this service's own env and
//! the Pub/Sub push subscription's configured endpoint URL.

use axum::extract::State;
use axum::http::StatusCode;
use serde::Deserialize;

use super::state::{decode_queued, NotQueued, ProtoState};

#[derive(Deserialize)]
pub(super) struct PushAuth {
    token: String,
}

#[derive(Deserialize)]
struct PushEnvelope {
    message: PushMessage,
}

#[derive(Deserialize)]
struct PushMessage {
    data: String,
    #[serde(rename = "messageId", default)]
    message_id: Option<String>,
}

/// Pure: does the request's token match the configured push secret? `None`
/// (push not configured at all) always rejects -- there is no "open" default,
/// since a misconfigured push endpoint would let anyone forge submissions into a
/// customer's tree.
pub(super) fn push_token_is_valid(provided: &str, expected: Option<&str>) -> bool {
    expected.is_some_and(|e| {
        !e.trim().is_empty() && crate::secret::secret_eq(provided.as_bytes(), e.as_bytes())
    })
}

/// Pure: decode a Pub/Sub push envelope into `(partner, record_bytes)`, ready for `ProtoState::ingest`. The error is the
/// class of a message that can never be recorded: `envelope`, `base64`, or one of [`decode_queued`]'s.
#[cfg(test)]
fn decode_push_body(body: &[u8]) -> Result<(String, Vec<u8>), &'static str> {
    decode_push_body_with_id(body).map(|(partner, record, _)| (partner, record))
}

/// The partner, the record and the submission id (`q:` and the Pub/Sub message id, when the envelope has one).
pub(super) fn decode_push_body_with_id(
    body: &[u8],
) -> Result<(String, Vec<u8>, Option<String>), &'static str> {
    let envelope: PushEnvelope = serde_json::from_slice(body).map_err(|_| "envelope")?;
    use base64::Engine;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&envelope.message.data)
        .map_err(|_| "base64")?;
    let (partner, record) = decode_queued(&decoded)?;
    Ok((
        partner,
        record,
        envelope.message.message_id.map(|m| format!("q:{m}")),
    ))
}

/// One authenticated push delivery. Any non-2xx response makes Pub/Sub redeliver, so only a failure that a retry can fix
/// (a failed save) answers 500; a message that can never be recorded is acknowledged with 200, counted and logged by class
/// (never redelivered forever).
pub(super) async fn handle_push(state: &ProtoState, body: &[u8]) -> StatusCode {
    let (partner, record, id) = match decode_push_body_with_id(body) {
        Ok(decoded) => decoded,
        Err(class) => {
            state.record_drop(class);
            return StatusCode::OK;
        }
    };
    match state.ingest_queued(&partner, &record, id.as_deref()).await {
        Ok(_) => StatusCode::OK,
        Err(NotQueued::Drop(class)) => {
            state.record_drop(class);
            StatusCode::OK
        }
        Err(NotQueued::Retry) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// `POST /internal/pubsub-push?token=...` -- Pub/Sub calls this directly.
pub(super) async fn pubsub_push(
    State(state): State<ProtoState>,
    crate::refusal::ClosedQuery(auth): crate::refusal::ClosedQuery<PushAuth>,
    body: axum::body::Bytes,
) -> StatusCode {
    let expected = crate::secret::usable_secret(std::env::var("ENTROPA_PUBSUB_PUSH_TOKEN").ok());
    if !push_token_is_valid(&auth.token, expected.as_deref()) {
        return StatusCode::UNAUTHORIZED;
    }
    handle_push(&state, &body).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_blank_configured_push_token_never_matches() {
        for blank in ["", " ", "   "] {
            assert!(!push_token_is_valid(blank, Some(blank)), "{blank:?}");
        }
    }

    #[test]
    fn a_matching_token_is_valid() {
        assert!(push_token_is_valid("real-secret", Some("real-secret")));
    }

    #[test]
    fn a_wrong_token_is_rejected() {
        assert!(!push_token_is_valid("guessed", Some("real-secret")));
    }

    #[test]
    fn push_is_rejected_when_no_secret_is_configured_at_all() {
        assert!(!push_token_is_valid("anything", None));
    }

    #[test]
    fn an_empty_configured_secret_never_validates_anything() {
        // Guards against a misconfigured empty env var silently becoming an
        // "auth always passes" hole.
        assert!(!push_token_is_valid("", Some("")));
        assert!(!push_token_is_valid("x", Some("")));
    }

    fn real_pubsub_envelope(partner: &str, payload: &str) -> Vec<u8> {
        use base64::Engine;
        let inner = serde_json::json!({ "partner": partner, "payload": payload });
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(inner.to_string().as_bytes());
        serde_json::json!({
            "message": { "data": encoded, "messageId": "123", "orderingKey": partner },
            "subscription": "projects/p/subscriptions/s",
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn decodes_a_real_pubsub_push_envelope_shape() {
        let body = real_pubsub_envelope("acme-corp", "deadbeef");
        let (partner, record) = decode_push_body(&body).unwrap();
        assert_eq!(partner, "acme-corp");
        let (payload, label) = entropa_core::transparency_log::decode_record(&record).unwrap();
        assert_eq!(payload, "deadbeef");
        assert_eq!(label, None);
    }

    #[test]
    fn rejects_a_body_that_isnt_a_pubsub_envelope_at_all() {
        assert!(decode_push_body(b"not json").is_err());
    }

    #[test]
    fn rejects_a_message_data_field_that_isnt_valid_base64() {
        let body = serde_json::json!({
            "message": { "data": "not-base64!!!" },
        })
        .to_string();
        assert!(decode_push_body(body.as_bytes()).is_err());
    }

    // ---- a message that can never be recorded is acknowledged, dropped, counted and logged by class; never redelivered forever ----

    fn envelope_of(inner: &[u8]) -> Vec<u8> {
        use base64::Engine;
        serde_json::json!({
            "message": { "data": base64::engine::general_purpose::STANDARD.encode(inner) }
        })
        .to_string()
        .into_bytes()
    }

    #[tokio::test]
    async fn q2_an_oversize_payload_is_acknowledged_dropped_and_counted() {
        let s = ProtoState::new();
        let inner = serde_json::json!({
            "partner": "acme",
            "payload": "x".repeat(entropa_core::transparency_log::MAX_FIELD_BYTES + 1),
        })
        .to_string();
        assert_eq!(
            handle_push(&s, &envelope_of(inner.as_bytes())).await,
            StatusCode::OK
        );
        assert_eq!(s.len("acme"), 0);
        assert_eq!(s.dropped_messages("too_large"), 1);
    }

    #[tokio::test]
    async fn q3_each_kind_of_permanently_malformed_message_is_acknowledged_and_counted_by_class() {
        let s = ProtoState::new();
        let cases: [(Vec<u8>, &str); 4] = [
            (b"not json".to_vec(), "envelope"),
            (
                br#"{"message":{"data":"!!not base64!!"}}"#.to_vec(),
                "base64",
            ),
            (envelope_of(b"not json either"), "message"),
            (
                envelope_of(br#"{"partner":"a/b","payload":"x"}"#),
                "partner",
            ),
        ];
        for (body, class) in cases {
            assert_eq!(handle_push(&s, &body).await, StatusCode::OK, "{class}");
            assert_eq!(s.dropped_messages(class), 1, "{class}");
        }
        assert_eq!(s.partner_count(), 0);
    }

    #[tokio::test]
    async fn q4_a_failed_save_is_a_server_error_so_the_message_is_redelivered_and_it_is_not_counted_as_dropped(
    ) {
        let s = ProtoState::new();
        s.fail_saves(true);
        let body = envelope_of(br#"{"partner":"acme","payload":"real"}"#);
        assert_eq!(
            handle_push(&s, &body).await,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        for class in ["envelope", "base64", "message", "partner", "too_large"] {
            assert_eq!(s.dropped_messages(class), 0, "{class}");
        }
        s.fail_saves(false);
        assert_eq!(handle_push(&s, &body).await, StatusCode::OK);
        assert_eq!(s.len("acme"), 1);
    }

    #[test]
    fn q6_the_drop_log_line_names_the_class_and_never_the_message() {
        let line = super::super::state::drop_log_line("too_large");
        assert!(
            line.contains("dropped") && line.contains("too_large"),
            "{line}"
        );
        assert!(!line.contains('\n'), "{line}");
    }
}
