//! A pull seam for the sequencer, paired with `pubsub::Publisher` on the
//! ingest side — real Pub/Sub pull+ack over REST, plus a fake for tests.
//! See `a stage record (not published)`.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PulledMessage {
    pub ack_id: String,
    pub data: Vec<u8>,
    /// The message's Pub/Sub id, the same on every redelivery.
    pub message_id: Option<String>,
}

pub trait Subscriber: Send + Sync {
    fn pull(
        &self,
        max_messages: usize,
    ) -> impl std::future::Future<Output = Result<Vec<PulledMessage>, String>> + Send;

    fn ack(
        &self,
        ack_ids: &[String],
    ) -> impl std::future::Future<Output = Result<(), String>> + Send;
}

/// Decodes a Pub/Sub pull response into its messages, and the ack ids of messages whose data is not base64 (set aside, so
/// one bad message never fails the rest of the batch).
fn decode_pull_response(body: &[u8]) -> Result<(Vec<PulledMessage>, Vec<String>), String> {
    #[derive(serde::Deserialize)]
    struct PulledEnvelope {
        #[serde(rename = "ackId")]
        ack_id: String,
        message: PubSubMessage,
    }
    #[derive(serde::Deserialize)]
    struct PubSubMessage {
        data: String,
        #[serde(rename = "messageId", default)]
        message_id: Option<String>,
    }
    #[derive(serde::Deserialize)]
    struct PullResponse {
        #[serde(rename = "receivedMessages", default)]
        received_messages: Vec<PulledEnvelope>,
    }
    use base64::Engine;
    let parsed: PullResponse = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let mut messages = Vec::new();
    let mut undecodable = Vec::new();
    for env in parsed.received_messages {
        match base64::engine::general_purpose::STANDARD.decode(&env.message.data) {
            Ok(data) => messages.push(PulledMessage {
                ack_id: env.ack_id,
                data,
                message_id: env.message.message_id,
            }),
            Err(_) => undecodable.push(env.ack_id),
        }
    }
    Ok((messages, undecodable))
}

/// Real Pub/Sub subscriber, REST-based — same auth pattern as
/// `pubsub::PubSubPublisher`. Not independently unit-tested (real network
/// I/O), same posture as `persistence.rs`'s async functions.
pub struct PubSubSubscriber {
    pub subscription: String,
}

impl Subscriber for PubSubSubscriber {
    async fn pull(&self, max_messages: usize) -> Result<Vec<PulledMessage>, String> {
        let project = crate::persistence::project().ok_or("GCP_PROJECT not set")?;
        let client = crate::persistence::http_client();
        let token = crate::persistence::access_token(client)
            .await
            .ok_or("could not obtain an access token")?;
        let url = format!(
            "https://pubsub.googleapis.com/v1/projects/{project}/subscriptions/{}:pull",
            self.subscription
        );
        let body = serde_json::json!({ "maxMessages": max_messages });
        let resp = client
            .post(&url)
            .bearer_auth(token)
            .json(&body)
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("pull failed: HTTP {}", resp.status()));
        }
        let body = resp.bytes().await.map_err(|e| e.to_string())?;
        let (messages, undecodable) = decode_pull_response(&body)?;
        if !undecodable.is_empty() {
            // a message that is not base64 can never be recorded: acknowledge it rather than have it redelivered forever
            for _ in &undecodable {
                eprintln!("transparency: dropped a queued message that can never be recorded (class base64)");
            }
            self.ack(&undecodable).await?;
        }
        Ok(messages)
    }

    async fn ack(&self, ack_ids: &[String]) -> Result<(), String> {
        if ack_ids.is_empty() {
            return Ok(());
        }
        let project = crate::persistence::project().ok_or("GCP_PROJECT not set")?;
        let client = crate::persistence::http_client();
        let token = crate::persistence::access_token(client)
            .await
            .ok_or("could not obtain an access token")?;
        let url = format!(
            "https://pubsub.googleapis.com/v1/projects/{project}/subscriptions/{}:acknowledge",
            self.subscription
        );
        let body = serde_json::json!({ "ackIds": ack_ids });
        let resp = client
            .post(&url)
            .bearer_auth(token)
            .json(&body)
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("ack failed: HTTP {}", resp.status()));
        }
        Ok(())
    }
}

/// An in-memory fake, for testing the sequencer's drain loop without any
/// real GCP calls -- mirrors `pubsub::FakePublisher`.
#[derive(Default)]
pub struct FakeSubscriber {
    pub queue: std::sync::Mutex<Vec<PulledMessage>>,
    pub acked: std::sync::Mutex<Vec<String>>,
    /// This many next acks fail and acknowledge nothing.
    pub fail_acks: std::sync::atomic::AtomicUsize,
}

impl FakeSubscriber {
    pub fn push(&self, ack_id: &str, data: &[u8]) {
        self.queue.lock().unwrap().push(PulledMessage {
            ack_id: ack_id.to_string(),
            data: data.to_vec(),
            message_id: None,
        });
    }

    /// Queue a message that carries a Pub/Sub message id.
    pub fn push_with_id(&self, ack_id: &str, message_id: &str, data: &[u8]) {
        self.queue.lock().unwrap().push(PulledMessage {
            ack_id: ack_id.to_string(),
            data: data.to_vec(),
            message_id: Some(message_id.to_string()),
        });
    }
}

impl Subscriber for FakeSubscriber {
    async fn pull(&self, max_messages: usize) -> Result<Vec<PulledMessage>, String> {
        let mut queue = self.queue.lock().unwrap();
        let take = max_messages.min(queue.len());
        Ok(queue.drain(..take).collect())
    }

    async fn ack(&self, ack_ids: &[String]) -> Result<(), String> {
        use std::sync::atomic::Ordering;
        if self
            .fail_acks
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err("fake subscriber configured to fail an ack".to_string());
        }
        self.acked.lock().unwrap().extend_from_slice(ack_ids);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fake_subscriber_pulls_up_to_max_messages() {
        let s = FakeSubscriber::default();
        s.push("a", b"one");
        s.push("b", b"two");
        s.push("c", b"three");
        let pulled = s.pull(2).await.unwrap();
        assert_eq!(pulled.len(), 2);
        assert_eq!(pulled[0].data, b"one");
        assert_eq!(pulled[1].data, b"two");
        // Draining leaves the rest for the next pull.
        let rest = s.pull(10).await.unwrap();
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].data, b"three");
    }

    #[tokio::test]
    async fn fake_subscriber_pull_on_empty_queue_returns_empty() {
        let s = FakeSubscriber::default();
        assert!(s.pull(5).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn fake_subscriber_records_acked_ids() {
        let s = FakeSubscriber::default();
        s.ack(&["x".to_string(), "y".to_string()]).await.unwrap();
        assert_eq!(
            *s.acked.lock().unwrap(),
            vec!["x".to_string(), "y".to_string()]
        );
    }
}

#[cfg(test)]
mod batch_tests {
    //! One message whose data is not base64 does not fail the whole pulled batch.
    use super::*;

    fn response(datas: &[(&str, &str)]) -> Vec<u8> {
        serde_json::json!({
            "receivedMessages": datas
                .iter()
                .map(|(ack, data)| serde_json::json!({ "ackId": ack, "message": { "data": data } }))
                .collect::<Vec<_>>()
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn b1_a_bad_message_is_set_aside_and_the_rest_of_the_batch_is_kept() {
        use base64::Engine;
        let good = base64::engine::general_purpose::STANDARD.encode(b"{}");
        let body = response(&[("a1", &good), ("a2", "!!not base64!!"), ("a3", &good)]);
        let (messages, undecodable) = decode_pull_response(&body).unwrap();
        assert_eq!(
            messages
                .iter()
                .map(|m| m.ack_id.as_str())
                .collect::<Vec<_>>(),
            ["a1", "a3"]
        );
        assert_eq!(messages[0].data, b"{}");
        assert_eq!(undecodable, ["a2"]);
    }

    #[test]
    fn b2_an_empty_or_broken_response() {
        let (m, u) = decode_pull_response(b"{}").unwrap();
        assert!(m.is_empty() && u.is_empty());
        assert!(decode_pull_response(b"not json").is_err());
    }
}

#[cfg(test)]
mod fake_ack_tests {
    use super::*;

    #[tokio::test]
    async fn a_failing_ack_acknowledges_nothing_and_the_next_one_works() {
        let s = FakeSubscriber::default();
        s.fail_acks.store(1, std::sync::atomic::Ordering::SeqCst);
        assert!(s.ack(&["a".to_string()]).await.is_err());
        assert!(s.acked.lock().unwrap().is_empty());
        s.ack(&["b".to_string()]).await.unwrap();
        assert_eq!(*s.acked.lock().unwrap(), ["b".to_string()]);
    }

    #[test]
    fn a_pulled_message_keeps_its_message_id() {
        use base64::Engine;
        let data = base64::engine::general_purpose::STANDARD.encode(b"{}");
        let body = serde_json::json!({"receivedMessages": [
            {"ackId": "a1", "message": {"data": data, "messageId": "m-1"}}
        ]})
        .to_string();
        let (m, _) = decode_pull_response(body.as_bytes()).unwrap();
        assert_eq!(m[0].message_id.as_deref(), Some("m-1"));
    }
}

/// For the fuzz target only (`cargo fuzz` sets this cfg): no other build has it.
#[cfg(fuzzing)]
#[doc(hidden)]
pub fn fuzz_pull_response(data: &[u8]) {
    let _ = decode_pull_response(data);
}
