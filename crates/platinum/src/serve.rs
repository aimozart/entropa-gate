//! The serverless ingest: the same operations over HTTP, for Cloud Run (one instance, one writer).
//! Access control is the platform's (private service, caller identity); the body is never echoed.

use crate::lease::{Lease, LeaseConfig, SystemClock};
use crate::lease_gcs::GcsStore;
use crate::{
    ask_witnesses, export_built, plan_sync, shared_signer_for, snapshot, verify_council_with,
    verify_evidence_with, verify_with, witness_urls_from_env, write_back, write_checked_waiting,
    Ledger, SharedSigner, WitnessReply, WriteError,
};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use entropa_core::{CheckpointSigner, SignError};
use entropa_nodecore::{Met, Waits};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tower_http::timeout::RequestBodyTimeoutLayer;

const MAX_BODY: usize = 2 * 1024 * 1024;

/// At most this many verify or export reads run at once unless PLATINUM_MAX_READS says otherwise (each holds a whole copy of
/// a ledger while it runs, and where temporary files live in memory that copy is memory).
pub const DEFAULT_MAX_READS: usize = 2;
/// The highest read limit accepted (the default connection cap): a larger setting stops the server from starting.
pub const MAX_READS_CEILING: usize = 64;
/// The answer to a read past the limit: fixed, with no counts or paths.
const BUSY_BODY: &str = "{\"error\":\"too many reads at once, retry later\"}";
/// Seconds a refused reader is told to wait.
const BUSY_RETRY_AFTER: &str = "5";

/// The read limit from the value of PLATINUM_MAX_READS: unset or empty means [`DEFAULT_MAX_READS`]; anything but a whole
/// number from 1 to [`MAX_READS_CEILING`] is refused (the server does not start), never replaced by the default.
pub fn max_reads_from(value: Option<&std::ffi::OsStr>) -> Result<usize, String> {
    let Some(v) = entropa_core::env_text::env_text("PLATINUM_MAX_READS", value)?
        .map(str::trim)
        .filter(|v| !v.is_empty())
    else {
        return Ok(DEFAULT_MAX_READS);
    };
    match v.parse::<usize>() {
        Ok(n) if (1..=MAX_READS_CEILING).contains(&n) => Ok(n),
        _ => Err(format!(
            "PLATINUM_MAX_READS must be a whole number from 1 to {MAX_READS_CEILING}: refusing to start"
        )),
    }
}

/// The node directory, the one-writer mutex and each ledger's signer, loaded once at start (a key that could not be
/// loaded answers every request of its ledger with the load error).
struct Node {
    dir: PathBuf,
    write: Arc<tokio::sync::Mutex<()>>,
    decisions: Result<SharedSigner, String>,
    evidence: Result<SharedSigner, String>,
    council: Result<SharedSigner, String>,
    /// When set, a write starts only while this server holds the writer lease (checked under the writer).
    lease: Option<Arc<Lease>>,
    /// Tests only: runs in each verify or export after its copy of the ledger is taken and before it is read.
    pause: Option<ReadPause>,
    /// One permit per verify or export running now; a read that finds none free is answered 503 at once.
    reads: Arc<tokio::sync::Semaphore>,
    /// Held by the one export that is asking the witnesses; another export meanwhile does not ask them again.
    witness_flight: Arc<std::sync::Mutex<()>>,
    /// For each ledger, whether its lock was met held by another program. Used under the writer only.
    held: Arc<std::sync::Mutex<[Option<Held>; 3]>>,
}

/// A step run inside each verify or export while its copy of the ledger exists (tests hold reads there).
pub type ReadPause = Arc<dyn Fn() + Send + Sync>;

type Shared = Arc<Node>;

/// Why a write did not run.
enum Refused {
    /// The writer lease is not held (another writer has it, or it could not be confirmed).
    NoLease,
    /// The request was refused; its text goes back to the caller.
    Request(String),
    /// Another program holds the ledger's lock, and the writes have waited for [`HELD_FOR`].
    Busy,
    /// The node failed (store, files, signer); its text goes to the operator's log only.
    Internal(String),
}

/// How long the writes that meet a ledger's lock held by another program wait for it, in all and not each,
const HELD_FOR: Duration = Duration::from_secs(5);
/// asking this long apart.
const HELD_WAIT: Duration = Duration::from_millis(100);
/// When no write has met it for this long, the next one that does begins a time of its own.
const HELD_QUIET: Duration = Duration::from_secs(1);
/// The answer after that time, and the seconds the caller is told to wait.
const HELD_BODY: &str = "{\"error\":\"another program is writing this ledger, retry later\"}";
const HELD_RETRY_AFTER: &str = "1";

/// How long writes have waited for the lock of one ledger, and when the last one met it held.
#[derive(Clone, Copy)]
struct Held {
    waited: Duration,
    last: Instant,
}

/// Counts the wait of one write; every request that waits for the writer meanwhile goes on with the same count. A signature that takes
/// long between two waits of a write is no waiting.
fn waited(held: &mut Option<Held>, this_write_waited: bool, now: Instant) -> Duration {
    let so_far = held.map_or(Duration::ZERO, |h| match now - h.last {
        gap if gap < HELD_QUIET => h.waited + gap,
        _ if this_write_waited => h.waited,
        _ => Duration::ZERO,
    });
    *held = Some(Held {
        waited: so_far,
        last: now,
    });
    so_far
}

#[cfg(test)]
mod waited_tests {
    use super::*;

    #[test]
    fn only_the_time_between_two_waits_counts() {
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let mut held = None;
        let mut ask = |first: bool, ms: u64| waited(&mut held, !first, at(ms)).as_millis();
        assert_eq!(ask(true, 0), 0);
        assert_eq!(ask(false, 100), 100);
        assert_eq!(ask(false, 1_000), 1_000);
        // the event was signed meanwhile, for 40 seconds
        assert_eq!(ask(false, 41_000), 1_000);
        assert_eq!(ask(false, 41_100), 1_100);
        // the next write goes on with the count, and one after a quiet time begins its own
        assert_eq!(ask(true, 41_200), 1_200);
        assert_eq!(ask(true, 43_000), 0);
    }
}

/// Run one write under the writer: the guard is moved into the blocking task, so a cancelled request does not free the
/// writer before its write ends; the lease is checked there too, right before the write.
async fn write_one(
    s: Shared,
    ledger: Ledger,
    signer: Result<SharedSigner, String>,
    body: String,
) -> Response {
    let guard = s.write.clone().lock_owned().await;
    let dir = s.dir.clone();
    let lease = s.lease.clone();
    let held = s.held.clone();
    let done = tokio::task::spawn_blocking(move || {
        let _writer = guard;
        let mut held = held.lock().unwrap_or_else(|e| e.into_inner());
        let held = &mut held[match ledger {
            Ledger::Decisions => 0,
            Ledger::Evidence => 1,
            Ledger::Council => 2,
        }];
        let may_write = || lease.as_ref().is_none_or(|l| l.may_write());
        if !may_write() {
            return Err(Refused::NoLease);
        }
        let signer = signer.map_err(Refused::Internal)?;
        // signing can take long (a remote key): the lease is checked again after each signature, so after the checkpoint's,
        // which is the last step before the record line is written
        let checked = LeaseChecked {
            inner: &*signer,
            lease: lease.as_deref(),
            lost: std::sync::atomic::AtomicBool::new(false),
        };
        let (mut any, mut stopped) = (false, None);
        let mut ask_again = |met| {
            if waited(held, any, Instant::now()) >= HELD_FOR {
                // a change that was stopped is answered by its own words, which say how it is finished
                stopped = (met == Met::HeldLock).then_some(Refused::Busy);
                return false;
            }
            any = true;
            std::thread::sleep(HELD_WAIT);
            // it may have ended meanwhile, and then nothing is signed
            if !may_write() {
                stopped = Some(Refused::NoLease);
                return false;
            }
            true
        };
        let mut waits = Waits::while_it(&mut ask_again);
        let r = write_checked_waiting(&dir, ledger, &checked, &body, &mut waits);
        if let (Err(_), Some(why)) = (&r, stopped) {
            return Err(why);
        }
        *held = None;
        r.map_err(|e| {
            if checked.lost.load(std::sync::atomic::Ordering::SeqCst) {
                return Refused::NoLease;
            }
            match e {
                WriteError::Request(m) => Refused::Request(m),
                WriteError::Node(m) => Refused::Internal(m),
            }
        })
    })
    .await;
    let answer = match done {
        Ok(Ok(v)) => (StatusCode::OK, v.to_string()),
        Ok(Err(Refused::Busy)) => {
            eprintln!("write refused: {}", entropa_ledger::HELD_ELSEWHERE);
            let after = [(axum::http::header::RETRY_AFTER, HELD_RETRY_AFTER)];
            return (StatusCode::SERVICE_UNAVAILABLE, after, HELD_BODY).into_response();
        }
        Ok(Err(Refused::NoLease)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "{\"error\":\"no writer lease\"}".to_string(),
        ),
        Ok(Err(Refused::Request(e))) => (
            StatusCode::BAD_REQUEST,
            format!("{{\"error\":{}}}", serde_json::Value::String(e)),
        ),
        Ok(Err(Refused::Internal(e))) => {
            eprintln!("write failed: {e}");
            internal()
        }
        Err(_) => internal(),
    };
    answer.into_response()
}

/// A signer that refuses to hand out a signature once the writer lease no longer allows a write (checked after each
/// signature), so a write whose lease ran out or was taken while it was being signed stops before anything is written.
struct LeaseChecked<'a> {
    inner: &'a dyn CheckpointSigner,
    lease: Option<&'a Lease>,
    lost: std::sync::atomic::AtomicBool,
}
impl CheckpointSigner for LeaseChecked<'_> {
    fn algorithm(&self) -> &'static str {
        self.inner.algorithm()
    }
    fn pubkey_hex(&self) -> String {
        self.inner.pubkey_hex()
    }
    fn try_sign_hex(&self, msg: &[u8]) -> Result<String, SignError> {
        let sig = self.inner.try_sign_hex(msg)?;
        if self.lease.is_some_and(|l| !l.may_write()) {
            self.lost.store(true, std::sync::atomic::Ordering::SeqCst);
            return Err(SignError::Backend("the writer lease was lost".into()));
        }
        Ok(sig)
    }
}

/// The fixed answer for a failure on the node's side: nothing about paths, keys or the store reaches the caller.
fn internal() -> (StatusCode, String) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "{\"error\":\"internal\"}".to_string(),
    )
}

async fn decision(State(s): State<Shared>, body: String) -> Response {
    let signer = s.decisions.clone();
    write_one(s, Ledger::Decisions, signer, body).await
}

async fn evidence_post(State(s): State<Shared>, body: String) -> Response {
    let signer = s.evidence.clone();
    write_one(s, Ledger::Evidence, signer, body).await
}

async fn council_post(State(s): State<Shared>, body: String) -> Response {
    let signer = s.council.clone();
    write_one(s, Ledger::Council, signer, body).await
}

/// A verify or export that could not use its copy waits before it makes the next one: this long at first, and each time twice as long,
const FIRST_PAUSE: Duration = Duration::from_millis(5);
/// until this long after its first copy, when it makes the last one.
const COPY_AGAIN_FOR: Duration = Duration::from_secs(5);
/// A ledger whose files stay as they were copied for this long is not being written: its fault is answered.
const STILL_FOR: Duration = Duration::from_millis(300);

/// Waits while another program may be writing the ledger, whose files were as `was` when they were copied. False when no new copy is to
/// be made: nothing has changed, or the time since `first` is up. To be called without the writer, and on a thread of its own.
fn worth_another_copy(
    ledger: &std::path::Path,
    was: &Files,
    first: std::time::Instant,
    pause: &mut Duration,
) -> bool {
    let since = std::time::Instant::now();
    loop {
        let left = COPY_AGAIN_FOR.saturating_sub(first.elapsed());
        if left.is_zero() {
            return false;
        }
        std::thread::sleep(left.min(*pause));
        *pause = pause.saturating_mul(2);
        if files_of(ledger) != *was {
            return true;
        }
        if since.elapsed() >= STILL_FOR {
            return false;
        }
    }
}

/// The length and time of the files that a writer of records changes; None for one that is not there.
type Files = [Option<(u64, Option<std::time::SystemTime>)>; 3];
fn files_of(ledger: &std::path::Path) -> Files {
    ["records.log", "checkpoints.log", "ledger.id"].map(|f| {
        let m = std::fs::metadata(ledger.join(f)).ok()?;
        Some((m.len(), m.modified().ok()))
    })
}

/// How a verify or export reads its ledger: the writer is held only while the ledger is copied; the long replay reads the
/// copy, which is removed when it ends. An export also asks the witnesses (see [`ask_witnesses_outside_writer`]).
/// Each read first takes a read permit, without waiting: none free means 503 at once, before the writer is asked for. The
/// permit moves into the work and is given back when the work ends and its copy is removed, also when the client went away
/// (the work runs on) or the work panicked; it is not held while the answer is sent.
async fn snapshot_read(
    s: Shared,
    sub: &'static str,
    signer: Result<SharedSigner, String>,
    export: bool,
    read: fn(&std::path::Path, &str) -> Result<String, String>,
) -> Response {
    let Ok(permit) = s.reads.clone().try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(axum::http::header::RETRY_AFTER, BUSY_RETRY_AFTER)],
            BUSY_BODY,
        )
            .into_response();
    };
    let write = s.write.clone();
    let writer = s.write.clone().lock_owned().await;
    let dir = s.dir.clone();
    let pause = s.pause.clone();
    let flight = s.witness_flight.clone();
    let lease = s.lease.clone();
    let pubkey = signer
        .as_ref()
        .map(|k| k.pubkey_hex())
        .map_err(Clone::clone);
    match tokio::task::spawn_blocking(move || {
        // declared first, so given back last: after the copy below is removed
        let _permit = permit;
        let pubkey = pubkey?;
        let ledger = dir.join(sub);
        let mut writer = Some(writer);
        let mut wait = FIRST_PAUSE;
        let mut asked: Option<Asked> = None;
        let mut looks = entropa_nodecore::Looks::default();
        let first = std::time::Instant::now();
        loop {
            let guard = writer
                .take()
                .unwrap_or_else(|| write.clone().blocking_lock_owned());
            let was = files_of(&ledger);
            let snap = snapshot(&dir, sub);
            drop(guard);
            let answer = snap.and_then(|snap| {
                // a later copy gets what the witnesses said, before they are asked about what is new in it
                if let Some(a) = &asked {
                    keep_in_copy(&snap.dir().join(sub), sub, &a.said);
                }
                if export && asked.as_ref().is_none_or(|a| !a.twice) {
                    let lease = lease.as_deref();
                    let before = asked.as_ref();
                    if let Some(a) = ask_witnesses_outside_writer(
                        &dir,
                        snap.dir(),
                        sub,
                        &write,
                        &flight,
                        lease,
                        before,
                    )? {
                        asked = Some(a);
                    }
                }
                if let Some(p) = &pause {
                    p();
                }
                let whole = read(snap.dir(), &pubkey).and_then(|verified| {
                    if export {
                        export_built(snap.dir(), sub, verified, &pubkey).map(|v| v.to_string())
                    } else {
                        Ok(verified)
                    }
                });
                // a copy that ends in the middle of an append is judged against every copy before it
                whole.or_else(|e| {
                    let part = crate::sealed_answer(snap.dir(), sub, &pubkey, export, &mut looks)?;
                    part.ok_or(e)
                })
            });
            // our own writers wait while the copy is made, another program does not: the copy may end in the middle of what it writes.
            // Then a file of the ledger changes, and a new copy is judged. A fault that stays is answered as it is.
            if answer.is_ok() || !worth_another_copy(&ledger, &was, first, &mut wait) {
                return answer;
            }
        }
    })
    .await
    {
        Ok(Ok(v)) => (StatusCode::OK, v),
        Ok(Err(e)) => (StatusCode::CONFLICT, e),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal".to_string()),
    }
    .into_response()
}

/// What one export asked the witnesses.
struct Asked {
    /// How many records the checkpoint covers that was sent.
    size: usize,
    /// The witnesses that gave an answer: only they are asked again, so that one that is down is waited for once.
    answered: Vec<String>,
    /// The newest statement of each, as kept.
    said: Vec<WitnessReply>,
    /// They were asked a second time: there is no third.
    twice: bool,
}

/// An export's witness sync, without holding the writer while the witnesses are asked: what to send is read from the
/// export's copy of the ledger, the witnesses are asked with no lock held, and only keeping their statements takes the
/// writer again (briefly), in the live ledger and then in the copy, so the export carries them. Keeping never moves a
/// witness's state backwards (see [`write_back`]). One export asks at a time: another export meanwhile skips the asking and
/// carries the statements already kept (never a wrong one; at worst fewer than possible). With a writer lease, the live
/// ledger is written only while this server holds it (checked under the writer); while it does not hold the lease, the
/// statements are kept in the export's copy only, since another server may be writing the live ledger.
///
/// `before` is what this export asked about an earlier copy: then only the witnesses that answered are asked, and only when this copy
/// covers more records. None when nobody was asked now; a later copy may then ask.
fn ask_witnesses_outside_writer(
    dir: &std::path::Path,
    copy: &std::path::Path,
    sub: &str,
    write: &tokio::sync::Mutex<()>,
    flight: &std::sync::Mutex<()>,
    lease: Option<&Lease>,
    before: Option<&Asked>,
) -> Result<Option<Asked>, String> {
    let urls = match before {
        Some(b) => b.answered.clone(),
        None => witness_urls_from_env()?,
    };
    if urls.is_empty() {
        return Ok(None);
    }
    let Ok(_asking) = flight.try_lock() else {
        return Ok(None);
    };
    let plan = match plan_sync(&copy.join(sub), &urls) {
        Ok(Some(p)) if before.is_none_or(|b| p.size() > b.size) => p,
        Ok(_) => return Ok(None),
        Err(e) => {
            eprintln!("witness sync ({sub}) failed: {e}");
            return Ok(None);
        }
    };
    let mut asked = Asked {
        size: plan.size(),
        answered: Vec::new(),
        said: before.map(|b| b.said.clone()).unwrap_or_default(),
        twice: before.is_some(),
    };
    let mut replies = Vec::new();
    for (url, r) in urls.into_iter().zip(ask_witnesses(&plan)) {
        match r {
            Ok(reply) => {
                asked.answered.push(url);
                replies.extend(reply);
            }
            Err(e) => eprintln!("witness sync ({sub}) failed: {e}"),
        }
    }
    if replies.is_empty() {
        return Ok(Some(asked));
    }
    let kept: Vec<_> = {
        let _writer = write.blocking_lock();
        if lease.is_some_and(|l| !l.may_write()) {
            // not the writer: the live ledger is left alone; the copy judges each reply against its own kept state
            replies
        } else {
            write_back(&dir.join(sub), &replies)
                .into_iter()
                .zip(replies)
                .filter_map(|(r, reply)| match r {
                    Ok(()) => Some(reply),
                    Err(e) => {
                        eprintln!("witness sync ({sub}) failed: {e}");
                        None
                    }
                })
                .collect()
        }
    };
    keep_in_copy(&copy.join(sub), sub, &kept);
    asked
        .said
        .retain(|old| !kept.iter().any(|new| new.base == old.base));
    asked.said.extend(kept);
    Ok(Some(asked))
}

/// Put what the witnesses said into the copy of the ledger that is shown.
fn keep_in_copy(ledger: &std::path::Path, sub: &str, said: &[WitnessReply]) {
    for r in write_back(ledger, said) {
        if let Err(e) = r {
            eprintln!("witness sync ({sub}) failed: {e}");
        }
    }
}

async fn verify_all(State(s): State<Shared>) -> Response {
    let signer = s.decisions.clone();
    snapshot_read(s, "ledger", signer, false, verify_with).await
}

async fn export_ai(State(s): State<Shared>) -> Response {
    let signer = s.decisions.clone();
    snapshot_read(s, "ledger", signer, true, verify_with).await
}

async fn verify_evidence_all(State(s): State<Shared>) -> Response {
    let signer = s.evidence.clone();
    snapshot_read(s, "evidence-ledger", signer, false, verify_evidence_with).await
}

async fn export_ev(State(s): State<Shared>) -> Response {
    let signer = s.evidence.clone();
    snapshot_read(s, "evidence-ledger", signer, true, verify_evidence_with).await
}

async fn verify_council_all(State(s): State<Shared>) -> Response {
    let signer = s.council.clone();
    snapshot_read(s, "council-ledger", signer, false, verify_council_with).await
}

async fn export_co(State(s): State<Shared>) -> Response {
    let signer = s.council.clone();
    snapshot_read(s, "council-ledger", signer, true, verify_council_with).await
}

async fn pubkey(State(s): State<Shared>) -> (StatusCode, String) {
    match &s.decisions {
        Ok(p) => (StatusCode::OK, p.pubkey_hex()),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "no key".to_string()),
    }
}

/// The service's routes over the node directory `dir`, signing with the given signers (a server loads them once, at
/// start; a ledger whose signer could not be loaded answers each of its requests with the load error).
pub fn router_with(
    dir: PathBuf,
    decisions: Result<SharedSigner, String>,
    evidence: Result<SharedSigner, String>,
    council: Result<SharedSigner, String>,
) -> Router {
    router_with_lease(dir, decisions, evidence, council, None)
}

/// As [`router_with`], and with a writer lease every write must hold (503 while it is not held; reads still answer).
pub fn router_with_lease(
    dir: PathBuf,
    decisions: Result<SharedSigner, String>,
    evidence: Result<SharedSigner, String>,
    council: Result<SharedSigner, String>,
    lease: Option<Arc<Lease>>,
) -> Router {
    router_full(
        dir,
        decisions,
        evidence,
        council,
        lease,
        None,
        DEFAULT_MAX_READS,
    )
}

/// Tests only: as [`router_with`], with `pause` run inside each verify and export while its copy of the ledger exists.
#[doc(hidden)]
pub fn router_with_read_pause(
    dir: PathBuf,
    decisions: Result<SharedSigner, String>,
    evidence: Result<SharedSigner, String>,
    council: Result<SharedSigner, String>,
    pause: ReadPause,
) -> Router {
    router_full(
        dir,
        decisions,
        evidence,
        council,
        None,
        Some(pause),
        DEFAULT_MAX_READS,
    )
}

fn router_full(
    dir: PathBuf,
    decisions: Result<SharedSigner, String>,
    evidence: Result<SharedSigner, String>,
    council: Result<SharedSigner, String>,
    lease: Option<Arc<Lease>>,
    pause: Option<ReadPause>,
    max_reads: usize,
) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/decision", post(decision))
        .route("/v1/verify", get(verify_all))
        .route("/v1/pubkey", get(pubkey))
        .route("/v1/evidence", post(evidence_post))
        .route("/v1/evidence/verify", get(verify_evidence_all))
        .route("/v1/export", get(export_ai))
        .route("/v1/evidence/export", get(export_ev))
        .route("/v1/council", post(council_post))
        .route("/v1/council/verify", get(verify_council_all))
        .route("/v1/council/export", get(export_co))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(Arc::new(Node {
            decisions,
            evidence,
            council,
            write: Arc::new(tokio::sync::Mutex::new(())),
            dir,
            lease,
            pause,
            reads: Arc::new(tokio::sync::Semaphore::new(max_reads)),
            witness_flight: Arc::new(std::sync::Mutex::new(())),
            held: Arc::default(),
        }))
}

/// The writer lease's object in the bucket, and how long a lease lasts and how much must be left to write.
pub const LEASE_OBJECT: &str = "ledger/writer-lease";
/// Lease timing: 30 s from the last renewal, writes stop with 10 s left; renewed every 10 s.
pub const LEASE: LeaseConfig = LeaseConfig {
    ttl: 30,
    margin: 10,
};
const LEASE_TICK: std::time::Duration = std::time::Duration::from_secs(10);

/// The writer lease from the settings: PLATINUM_LEASE_BUCKET unset or empty means none (one machine, where the operating
/// system's lock is enough); otherwise a lease on that bucket under a fresh random holder id, not yet held.
pub fn lease_from_vars(get: impl Fn(&str) -> Option<String>) -> Result<Option<Arc<Lease>>, String> {
    let Some(bucket) = get("PLATINUM_LEASE_BUCKET")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
    else {
        return Ok(None);
    };
    let store = GcsStore::new(&bucket)?;
    let mut id = [0u8; 16];
    getrandom::getrandom(&mut id).map_err(|_| "no random holder id".to_string())?;
    Ok(Some(Arc::new(Lease::new(
        Arc::new(store),
        Arc::new(SystemClock),
        LEASE_OBJECT,
        &hex::encode(id),
        LEASE,
    ))))
}

/// Keep the lease: take it when free, renew it while held, on a thread of its own (the store calls block).
fn keep_lease(lease: Arc<Lease>) {
    std::thread::spawn(move || loop {
        if let Err(e) = lease.tick() {
            eprintln!("writer lease: {e}");
        }
        std::thread::sleep(LEASE_TICK);
    });
}

/// One setting of the server: a value that is set but is no text is an error, never "not set".
fn setting(name: &str) -> Result<Option<String>, String> {
    let raw = std::env::var_os(name);
    Ok(entropa_core::env_text::env_text(name, raw.as_deref())?.map(String::from))
}

/// Serve until the process is stopped.
pub fn run(dir: PathBuf) -> Result<(), String> {
    let port = setting("PORT")?
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(8080);
    // loopback unless told otherwise: the deploy script sets BIND=0.0.0.0 itself
    let bind = setting("BIND")?.unwrap_or_else(|| "127.0.0.1".to_string());
    let limits = Limits::from_env()?;
    let max_reads = max_reads_from(std::env::var_os("PLATINUM_MAX_READS").as_deref())?;
    // read again where they are used; one that is no text ends the start here
    for name in ["WITNESS_URLS", "ENTROPA_GCP_KMS_KEY", "GCP_ACCESS_TOKEN"] {
        setting(name)?;
    }
    let bucket = setting("PLATINUM_LEASE_BUCKET")?;
    let lease = lease_from_vars(|_| bucket.clone())?;
    if let Some(l) = &lease {
        keep_lease(l.clone());
    }
    let app = router_full(
        dir.clone(),
        shared_signer_for(&dir, Ledger::Decisions),
        shared_signer_for(&dir, Ledger::Evidence),
        shared_signer_for(&dir, Ledger::Council),
        lease,
        None,
        max_reads,
    )
    .layer(RequestBodyTimeoutLayer::new(limits.body));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| "no runtime".to_string())?;
    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind((bind.as_str(), port))
            .await
            .map_err(|_| "cannot bind".to_string())?;
        let addr = listener
            .local_addr()
            .map_err(|_| "cannot bind".to_string())?;
        eprintln!("listening on {addr}");
        serve_limited(listener, app, &limits).await
    })
}

/// The server's connection limits, each settable for tests and operators (a value that is not a positive whole number
/// keeps the default; one that is no text is refused).
struct Limits {
    /// A client must send a request's whole header block within this (PLATINUM_HEADER_TIMEOUT_SECS, default 10).
    header: Duration,
    /// A request body must arrive within this (PLATINUM_BODY_TIMEOUT_SECS, default 30).
    body: Duration,
    /// At most this many connections are served at once; more wait to be accepted (PLATINUM_MAX_CONNECTIONS, default 64).
    max_connections: usize,
    /// A write to the client that makes no progress for this long ends the connection (PLATINUM_WRITE_TIMEOUT_SECS,
    /// default 30).
    write_idle: Duration,
    /// No connection is served for longer than this, however its writes go (PLATINUM_CONNECTION_MAX_SECS, default 600).
    connection_max: Duration,
}

impl Limits {
    fn from_env() -> Result<Self, String> {
        let num = |k: &str, default: u64| -> Result<u64, String> {
            Ok(setting(k)?
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|n| *n > 0)
                .unwrap_or(default))
        };
        Ok(Limits {
            header: Duration::from_secs(num("PLATINUM_HEADER_TIMEOUT_SECS", 10)?),
            body: Duration::from_secs(num("PLATINUM_BODY_TIMEOUT_SECS", 30)?),
            max_connections: usize::try_from(num("PLATINUM_MAX_CONNECTIONS", 64)?).unwrap_or(64),
            write_idle: Duration::from_secs(num("PLATINUM_WRITE_TIMEOUT_SECS", 30)?),
            connection_max: Duration::from_secs(num("PLATINUM_CONNECTION_MAX_SECS", 600)?),
        })
    }
}

/// Accept connections while a slot is free and serve each over HTTP/1 with a timer, so the header timeout applies.
async fn serve_limited(
    listener: tokio::net::TcpListener,
    app: Router,
    limits: &Limits,
) -> Result<(), String> {
    let slots = Arc::new(tokio::sync::Semaphore::new(limits.max_connections));
    loop {
        let slot = slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| "server stopped".to_string())?;
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(_) => {
                // out of file handles and the like: wait a moment rather than spin
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let service = TowerToHyperService::new(app.clone());
        let header = limits.header;
        let stream = TimedIo::new(stream, limits.write_idle, limits.connection_max);
        tokio::spawn(async move {
            let _slot = slot;
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(header)
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

/// A served connection's stream with limits on writing to the client: a write that makes no progress for `idle`, or any
/// write once the connection has been open for `total`, fails (and the connection ends), so a client that does not read
/// cannot hold a connection slot.
struct TimedIo<T> {
    inner: T,
    idle: Duration,
    /// When the connection must end.
    deadline: tokio::time::Instant,
    /// Armed while a write is waiting on the client; reset whenever a write makes progress.
    stalled: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl<T> TimedIo<T> {
    fn new(inner: T, idle: Duration, total: Duration) -> Self {
        TimedIo {
            inner,
            idle,
            deadline: tokio::time::Instant::now() + total,
            stalled: None,
        }
    }

    /// Apply the limits to one poll of a write-side call: past the deadline it fails, a ready result disarms the idle
    /// timer, and a pending one arms it (and fails once it fires).
    fn limit<R>(
        &mut self,
        cx: &mut std::task::Context<'_>,
        polled: std::task::Poll<std::io::Result<R>>,
    ) -> std::task::Poll<std::io::Result<R>> {
        use std::task::Poll;
        let timed_out =
            || std::io::Error::new(std::io::ErrorKind::TimedOut, "the client is not reading");
        if tokio::time::Instant::now() >= self.deadline {
            return Poll::Ready(Err(timed_out()));
        }
        match polled {
            Poll::Ready(r) => {
                self.stalled = None;
                Poll::Ready(r)
            }
            Poll::Pending => {
                let idle = self.idle;
                let deadline = self.deadline;
                let timer = self.stalled.get_or_insert_with(|| {
                    let until = (tokio::time::Instant::now() + idle).min(deadline);
                    Box::pin(tokio::time::sleep_until(until))
                });
                match std::future::Future::poll(timer.as_mut(), cx) {
                    Poll::Ready(()) => Poll::Ready(Err(timed_out())),
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for TimedIo<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for TimedIo<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let polled = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        self.limit(cx, polled)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let polled = std::pin::Pin::new(&mut self.inner).poll_flush(cx);
        self.limit(cx, polled)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A client that does not read cannot hold a connection: a write that makes no progress for the idle limit fails, and so
/// does any write once the connection has been open for the total limit, however slowly the client keeps reading.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod write_limit_tests {
    use super::TimedIo;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn sv2a_a_write_the_client_never_reads_fails_after_the_idle_limit() {
        let (server, _client) = tokio::io::duplex(16);
        let mut io = TimedIo::new(server, Duration::from_millis(300), Duration::from_secs(60));
        let r = tokio::time::timeout(Duration::from_secs(3), io.write_all(&[0u8; 64])).await;
        assert!(
            matches!(r, Ok(Err(ref e)) if e.kind() == std::io::ErrorKind::TimedOut),
            "a stalled write did not fail with a timeout: {r:?}"
        );
    }

    #[tokio::test]
    async fn sv2b_a_client_that_reads_a_byte_at_a_time_is_cut_off_at_the_total_limit() {
        let (server, mut client) = tokio::io::duplex(1);
        let reader = tokio::spawn(async move {
            let mut b = [0u8; 1];
            while client.read(&mut b).await.is_ok_and(|n| n > 0) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let mut io = TimedIo::new(server, Duration::from_secs(60), Duration::from_millis(500));
        let r = tokio::time::timeout(Duration::from_secs(3), io.write_all(&[0u8; 200])).await;
        reader.abort();
        assert!(
            matches!(r, Ok(Err(ref e)) if e.kind() == std::io::ErrorKind::TimedOut),
            "a slow reader kept the connection past the total limit: {r:?}"
        );
    }

    #[tokio::test]
    async fn sv2c_a_client_that_reads_promptly_gets_the_whole_response() {
        let (server, mut client) = tokio::io::duplex(64);
        let reader = tokio::spawn(async move {
            let mut all = Vec::new();
            client.read_to_end(&mut all).await.unwrap();
            all.len()
        });
        let mut io = TimedIo::new(server, Duration::from_secs(5), Duration::from_secs(30));
        io.write_all(&[7u8; 100_000]).await.unwrap();
        io.shutdown().await.unwrap();
        drop(io);
        assert_eq!(reader.await.unwrap(), 100_000);
    }
}
