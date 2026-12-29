//! The real transparency-log service — single writer, event-driven checkpointing, no
//! quorum/peer networking. See `a stage record (not published)`. Deployed
//! alongside the existing N=3 quorum validators, not replacing them yet — this stands
//! up independently so it can be verified live before anything old is decommissioned.
//!
//! Identity survives redeploys the same way the validators' does: `ENTROPA_PROBE_KEY`
//! loads a persisted key; unset uses a fresh one (fine for a first boot, but a real
//! deployment should set this so a customer's checkpoint-signer pubkey doesn't change
//! out from under them on every redeploy). Set but not a valid key: the service refuses
//! to start.

use entropa_api::transparency_proto::{router, ProtoState};
use entropa_core::pqc::Probe;

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Single fixed epoch — this design deliberately has no epoch-rotation complexity
/// (that existed in the old chain to isolate a corrupted history's tail from a fresh
/// restart; the incremental frontier here doesn't carry the same rollback-recovery
/// concern, since a genuinely bad append would fail Merkle verification, not silently
/// corrupt unrelated history).
const EPOCH: &str = "epoch-1";

#[tokio::main]
async fn main() {
    // Set but invalid refuses to start: a fresh identity would silently change the signer customers check against.
    // read as raw bytes: a value that is set but is not valid text is refused too, never taken as unset
    let raw = std::env::var_os("ENTROPA_PROBE_KEY");
    let identity = match entropa_core::env_text::env_text("ENTROPA_PROBE_KEY", raw.as_deref()) {
        Ok(v) => entropa_api::probe_key::identity_from_env(v),
        Err(e) => Err(e),
    };
    let probe = match identity {
        Ok(Some(p)) => p,
        Ok(None) => {
            eprintln!(
                "⚠️  ENTROPA_PROBE_KEY not set — using a fresh identity that will NOT survive \
                 a redeploy. Set it for any deployment customers actually rely on."
            );
            Probe::spawn()
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    // a short admin secret refuses to start (the admin panel would answer online guesses of it)
    let admin = std::env::var("ENTROPA_ADMIN_SECRET").ok();
    if let Err(e) = entropa_api::admin_secret_at_start(admin.as_deref()) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
    println!("🔑 transparency service identity: {}", probe.id());

    let state = match ProtoState::resume(EPOCH, probe).await {
        Ok(state) => state,
        Err(e) => {
            eprintln!("error: the transparency log could not be resumed: {e}");
            std::process::exit(1);
        }
    };

    // Deliberately alongside the existing HTTP /api/tx, not replacing it yet -- see
    // a stage record (not published)'s sequencing. Absent
    // ENTROPA_PUBSUB_SUBSCRIPTION (local/dev, or before the queue-fronted ingest tier
    // is cut over), the sequencer simply doesn't run a pull loop.
    if let Ok(subscription) = std::env::var("ENTROPA_PUBSUB_SUBSCRIPTION") {
        println!("📥 sequencer pull loop starting, subscription={subscription}");
        let sequencer_state = state.clone();
        let subscriber = entropa_api::pull_subscriber::PubSubSubscriber { subscription };
        tokio::spawn(async move {
            const HEARTBEAT_INTERVAL_SECS: u64 = 30;
            let mut last_heartbeat = now_secs();
            loop {
                match entropa_api::sequencer::drain_and_process(&sequencer_state, &subscriber, 20)
                    .await
                {
                    Ok(0) => tokio::time::sleep(std::time::Duration::from_secs(2)).await,
                    Ok(n) => println!("sequencer: processed {n} queued message(s)"),
                    Err(e) => {
                        eprintln!("sequencer: pull/process error: {e}");
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    }
                }
                let now = now_secs();
                if entropa_api::heartbeat::should_emit(last_heartbeat, now, HEARTBEAT_INTERVAL_SECS)
                {
                    println!(
                        "💓 sequencer alive — total_height={} customers={}",
                        sequencer_state.total_len(),
                        sequencer_state.partner_count()
                    );
                    last_heartbeat = now;
                }
            }
        });
    } else {
        println!(
            "ℹ️  ENTROPA_PUBSUB_SUBSCRIPTION not set — sequencer pull loop disabled, HTTP \
             /api/tx only"
        );
    }

    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080")
        .await
        .expect("bind :8080");
    println!("🌳 Transparency log service live at http://localhost:8080 — Merkle log, no quorum");
    // the connection's address is kept so that the admin login limit can key a client that sends no forwarding header
    entropa_http_limits::serve(
        listener,
        router(state),
        entropa_http_limits::Limits::api_from_env(),
    )
    .await
    .expect("serve");
}
