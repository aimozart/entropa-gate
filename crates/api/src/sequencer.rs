//! The sequencer's pull-and-process step: drains a batch from a
//! [`Subscriber`], ingests each message into a [`ProtoState`], and acks
//! the ones that were durably saved. A message whose save failed is left
//! un-acked, so Pub/Sub redelivers it rather than the record silently
//! vanishing; a message that can never be recorded is acked, counted and
//! logged by class instead of being redelivered forever. See
//! `a stage record (not published)`.

use crate::pull_subscriber::Subscriber;
use crate::transparency_proto::{decode_queued, NotQueued, ProtoState};

/// Process one pulled batch. A message whose record is saved is acknowledged; a message that can never be recorded
/// (malformed, a partner that is not a plain slug, a field over the record limit) is acknowledged too, counted and logged
/// by class, so it is not redelivered forever; a message whose save failed is left unacknowledged, so it is redelivered.
/// Returns how many were ingested.
pub async fn drain_and_process<S: Subscriber>(
    state: &ProtoState,
    subscriber: &S,
    max_messages: usize,
) -> Result<usize, String> {
    let messages = subscriber.pull(max_messages).await?;
    let mut ack_ids = Vec::new();
    let mut succeeded_count = 0;
    // partners whose save failed in this batch: their later messages are left for redelivery unprocessed, in order
    let mut waiting: std::collections::HashSet<String> = std::collections::HashSet::new();

    for message in messages {
        let (partner, record) = match decode_queued(&message.data) {
            Ok(decoded) => decoded,
            Err(class) => {
                state.record_drop(class);
                ack_ids.push(message.ack_id);
                continue;
            }
        };
        if waiting.contains(&partner) {
            continue;
        }
        let id = message.message_id.as_ref().map(|m| format!("q:{m}"));
        match state.ingest_queued(&partner, &record, id.as_deref()).await {
            Ok(_) => {
                ack_ids.push(message.ack_id);
                succeeded_count += 1;
            }
            Err(NotQueued::Drop(class)) => {
                state.record_drop(class);
                ack_ids.push(message.ack_id);
            }
            Err(NotQueued::Retry) => {
                waiting.insert(partner);
            }
        }
    }

    subscriber.ack(&ack_ids).await?;
    Ok(succeeded_count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pull_subscriber::FakeSubscriber;

    #[tokio::test]
    async fn drains_and_ingests_every_valid_message_in_order() {
        let state = ProtoState::new();
        let sub = FakeSubscriber::default();
        sub.push("ack-1", br#"{"partner":"acme","payload":"alpha"}"#);
        sub.push("ack-2", br#"{"partner":"acme","payload":"beta"}"#);

        let processed = drain_and_process(&state, &sub, 10).await.unwrap();

        assert_eq!(processed, 2);
        assert_eq!(state.len("acme"), 2);
    }

    #[tokio::test]
    async fn acks_what_it_ingested_and_what_can_never_be_ingested_but_never_a_failed_save() {
        let state = ProtoState::new();
        let sub = FakeSubscriber::default();
        sub.push("ack-good", br#"{"partner":"acme","payload":"real"}"#);
        sub.push("ack-bad", b"not valid json at all");

        let processed = drain_and_process(&state, &sub, 10).await.unwrap();

        assert_eq!(processed, 1);
        let mut acked = sub.acked.lock().unwrap().clone();
        acked.sort();
        assert_eq!(acked, vec!["ack-bad".to_string(), "ack-good".to_string()]);

        // a failed save is never acknowledged: the message is redelivered
        let state = ProtoState::new();
        state.fail_saves(true);
        let sub = FakeSubscriber::default();
        sub.push("ack-unsaved", br#"{"partner":"acme","payload":"real"}"#);
        let processed = drain_and_process(&state, &sub, 10).await.unwrap();
        assert_eq!(processed, 0);
        assert!(sub.acked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_malformed_message_does_not_block_processing_the_rest_of_the_batch() {
        let state = ProtoState::new();
        let sub = FakeSubscriber::default();
        sub.push("ack-1", b"garbage");
        sub.push(
            "ack-2",
            br#"{"partner":"acme","payload":"still-processed"}"#,
        );

        let processed = drain_and_process(&state, &sub, 10).await.unwrap();

        assert_eq!(processed, 1);
        assert_eq!(state.len("acme"), 1);
    }

    #[tokio::test]
    async fn an_empty_queue_processes_nothing_without_error() {
        let state = ProtoState::new();
        let sub = FakeSubscriber::default();
        let processed = drain_and_process(&state, &sub, 10).await.unwrap();
        assert_eq!(processed, 0);
    }

    #[tokio::test]
    async fn q5_a_malformed_message_is_acknowledged_and_counted_so_it_is_never_redelivered_forever()
    {
        let state = ProtoState::new();
        let sub = FakeSubscriber::default();
        sub.push("ack-bad", b"not valid json at all");
        sub.push(
            "ack-big",
            format!(
                r#"{{"partner":"acme","payload":"{}"}}"#,
                "x".repeat(entropa_core::transparency_log::MAX_FIELD_BYTES + 1)
            )
            .as_bytes(),
        );
        sub.push("ack-good", br#"{"partner":"acme","payload":"real"}"#);
        let processed = drain_and_process(&state, &sub, 10).await.unwrap();
        assert_eq!(processed, 1);
        let mut acked = sub.acked.lock().unwrap().clone();
        acked.sort();
        assert_eq!(
            acked,
            vec![
                "ack-bad".to_string(),
                "ack-big".to_string(),
                "ack-good".to_string()
            ]
        );
        assert_eq!(state.dropped_messages("message"), 1);
        assert_eq!(state.dropped_messages("too_large"), 1);
    }
}
