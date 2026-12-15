//! Contact-form service: validates a submission and forwards it to one private inbox. The inbox
//! address lives only in the service's environment; no page ever shows it. Spam controls: a hidden
//! field, a per-client hourly limit and daily share, and a daily cap; the client is the address the
//! trusted proxy saw, never one the client wrote. Slow clients are cut off. Replies never echo the input.

mod gmail;
pub use gmail::GmailMailer;

use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::Router;
use hyper::body::Incoming;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tower_service::Service;

const MAX_BODY: usize = 16 * 1024;
const REASON_DEFAULT: &str = "General";

/// A validated submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clean {
    /// Visitor name.
    pub name: String,
    /// Visitor email (used only as Reply-To in the private inbox).
    pub email: String,
    /// Topic.
    pub reason: String,
    /// Message text.
    pub message: String,
}

/// Why a submission was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    /// The hidden field was filled: a bot. Answered with a normal-looking success, nothing sent.
    Spam,
    /// Malformed input.
    Invalid,
}

fn plain_line(s: &str, max: usize) -> bool {
    !s.is_empty() && s.chars().count() <= max && !s.chars().any(char::is_control)
}

fn email_shape(s: &str) -> bool {
    if s.len() > 254 || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let mut parts = s.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..")
}

fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

/// Validate a JSON submission.
pub fn validate(v: &Value) -> Result<Clean, Reject> {
    if !v.is_object() {
        return Err(Reject::Invalid);
    }
    if !text(v, "website").is_empty() {
        return Err(Reject::Spam);
    }
    let name = text(v, "name").trim();
    let email = text(v, "email").trim();
    let message = text(v, "message").trim();
    if !plain_line(name, 100) || !email_shape(email) {
        return Err(Reject::Invalid);
    }
    if message.is_empty() || message.chars().count() > 5000 {
        return Err(Reject::Invalid);
    }
    let reason = text(v, "reason").trim();
    let reason = if plain_line(reason, 60) {
        reason
    } else {
        REASON_DEFAULT
    };
    Ok(Clean {
        name: name.to_string(),
        email: email.to_string(),
        reason: reason.to_string(),
        message: message.to_string(),
    })
}

/// What is sent to the private inbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Subject line (ASCII).
    pub subject: String,
    /// Plain-text body.
    pub body: String,
    /// The visitor's address, for the Reply-To header only.
    pub reply_to: String,
}

fn ascii(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii() && !c.is_control())
        .collect()
}

/// Build the message for a validated submission.
pub fn build_message(c: &Clean) -> Message {
    Message {
        subject: format!("Entropa contact: {}", ascii(&c.reason)),
        body: format!(
            "From: {} <{}>\nTopic: {}\n\n{}\n",
            c.name, c.email, c.reason, c.message
        ),
        reply_to: c.email.clone(),
    }
}

/// Sends a message to the private inbox.
pub trait Mailer: Send + Sync {
    /// Send one message.
    fn send(&self, m: &Message) -> Result<(), String>;
}

/// Request limits.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Submissions accepted per client address per hour.
    pub per_ip_per_hour: usize,
    /// Submissions accepted per day in total (a kill switch against floods).
    pub daily_cap: usize,
}

/// How the service tells clients apart and how long it waits for one. `Guard::default()` is what the binary uses, apart
/// from `trusted_hops`, which it must be told.
#[derive(Debug, Clone, Copy)]
pub struct Guard {
    /// How many proxies in front of the service append to X-Forwarded-For. The client is the entry that many places from
    /// the right (everything to its left was written by the client). 0: the header is ignored and the connection's own
    /// address is the client. On Cloud Run reached at its run.app address, Google's front end appends the address it saw: 1.
    pub trusted_hops: usize,
    /// Submissions accepted per client per day, well under the daily cap, so one client cannot shut the form for everyone.
    pub per_ip_per_day: usize,
    /// How long a client may take to send its request headers.
    pub header_timeout: Duration,
    /// How long a client may take to send its request body.
    pub body_timeout: Duration,
}

impl Default for Guard {
    fn default() -> Self {
        Guard {
            trusted_hops: 1,
            per_ip_per_day: 10,
            header_timeout: Duration::from_secs(5),
            body_timeout: Duration::from_secs(10),
        }
    }
}

/// The most clients remembered at once; a new client is refused while that many are remembered.
pub const MAX_TRACKED: usize = 10_000;
const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(86_400);

fn render(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v) => v.to_string(),
        IpAddr::V6(v) => match v.to_ipv4_mapped() {
            Some(m) => m.to_string(),
            None => {
                // a host can take any address in its /64, so the /64 is the client
                let s = v.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        },
    }
}

/// The client a request comes from: the X-Forwarded-For entry `trusted_hops` places from the right (the one the nearest
/// trusted proxy appended), else the connection's own address. A value the client wrote itself is never used.
pub fn client_key(xff: Option<&str>, trusted_hops: usize, peer: IpAddr) -> String {
    if trusted_hops > 0 {
        if let Some(h) = xff {
            let entries: Vec<&str> = h.split(',').map(str::trim).collect();
            if entries.len() >= trusted_hops {
                if let Ok(ip) = entries[entries.len() - trusted_hops].parse::<IpAddr>() {
                    return render(ip);
                }
            }
        }
    }
    render(peer)
}

/// The submissions accepted in the last day, per client and in total. Only accepted submissions are remembered, a client
/// is forgotten a day after its last one, and at most `MAX_TRACKED` clients are remembered.
pub struct Clients {
    limits: Limits,
    per_ip_per_day: usize,
    inner: Mutex<Recent>,
}

#[derive(Default)]
struct Recent {
    by_client: HashMap<String, VecDeque<Instant>>,
    /// Every accepted submission of the last day, oldest first.
    all: VecDeque<(Instant, String)>,
}

impl Clients {
    /// No client remembered yet.
    pub fn new(limits: Limits, per_ip_per_day: usize) -> Self {
        Clients {
            limits,
            per_ip_per_day,
            inner: Mutex::new(Recent::default()),
        }
    }

    /// Whether `key` may send one more submission at `now`; if so it is counted.
    pub fn allow(&self, key: &str, now: Instant) -> bool {
        let Ok(mut r) = self.inner.lock() else {
            return false;
        };
        let r = &mut *r;
        while let Some((t, k)) = r.all.front() {
            if now.saturating_duration_since(*t) < DAY {
                break;
            }
            if let Some(v) = r.by_client.get_mut(k) {
                v.pop_front();
                if v.is_empty() {
                    r.by_client.remove(k);
                }
            }
            r.all.pop_front();
        }
        if r.all.len() >= self.limits.daily_cap {
            return false;
        }
        match r.by_client.get(key) {
            Some(v) => {
                let hour = v
                    .iter()
                    .filter(|t| now.saturating_duration_since(**t) < HOUR)
                    .count();
                if hour >= self.limits.per_ip_per_hour || v.len() >= self.per_ip_per_day {
                    return false;
                }
            }
            None => {
                if self.limits.per_ip_per_hour == 0
                    || self.per_ip_per_day == 0
                    || r.by_client.len() >= MAX_TRACKED
                {
                    return false;
                }
            }
        }
        r.by_client
            .entry(key.to_string())
            .or_default()
            .push_back(now);
        r.all.push_back((now, key.to_string()));
        true
    }

    /// How many clients are remembered.
    pub fn tracked(&self) -> usize {
        self.inner.lock().map_or(0, |r| r.by_client.len())
    }
}

struct State_ {
    mailer: Arc<dyn Mailer>,
    clients: Clients,
    trusted_hops: usize,
    body_timeout: Duration,
}

async fn submit(
    State(st): State<Arc<State_>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> (StatusCode, &'static str) {
    let body =
        match tokio::time::timeout(st.body_timeout, axum::body::to_bytes(body, MAX_BODY)).await {
            Err(_) => return (StatusCode::REQUEST_TIMEOUT, r#"{"error":"timeout"}"#),
            Ok(Err(_)) => return (StatusCode::PAYLOAD_TOO_LARGE, r#"{"error":"too large"}"#),
            Ok(Ok(b)) => b,
        };
    let Ok(v) = serde_json::from_slice::<Value>(&body) else {
        return (StatusCode::BAD_REQUEST, r#"{"error":"invalid"}"#);
    };
    let clean = match validate(&v) {
        Ok(c) => c,
        Err(Reject::Spam) => return (StatusCode::OK, r#"{"ok":true}"#),
        Err(Reject::Invalid) => return (StatusCode::BAD_REQUEST, r#"{"error":"invalid"}"#),
    };
    let forwarded: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    let joined = forwarded.join(",");
    let xff = (!forwarded.is_empty()).then_some(joined.as_str());
    let key = client_key(xff, st.trusted_hops, peer.ip());
    if !st.clients.allow(&key, Instant::now()) {
        return (StatusCode::TOO_MANY_REQUESTS, r#"{"error":"slow down"}"#);
    }
    let msg = build_message(&clean);
    let mailer = st.mailer.clone();
    match tokio::task::spawn_blocking(move || mailer.send(&msg)).await {
        Ok(Ok(())) => (StatusCode::OK, r#"{"ok":true}"#),
        Ok(Err(reason)) => {
            // Short reason codes only (never the submission), so an operator can see why delivery failed.
            eprintln!("contact: delivery failed: {reason}");
            (StatusCode::BAD_GATEWAY, r#"{"error":"not sent"}"#)
        }
        Err(_) => (StatusCode::BAD_GATEWAY, r#"{"error":"not sent"}"#),
    }
}

/// The HTTP application with `Guard::default()`. Serve it with `into_make_service_with_connect_info::<SocketAddr>()`, or
/// use `serve`, which also bounds how long a client may take to send its headers.
pub fn app(mailer: Arc<dyn Mailer>, limits: Limits) -> Router {
    app_with(mailer, limits, &Guard::default())
}

/// The HTTP application with the given guard.
pub fn app_with(mailer: Arc<dyn Mailer>, limits: Limits, guard: &Guard) -> Router {
    let st = Arc::new(State_ {
        mailer,
        clients: Clients::new(limits, guard.per_ip_per_day),
        trusted_hops: guard.trusted_hops,
        body_timeout: guard.body_timeout,
    });
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/api/contact", post(submit))
        .route("/v1/contact", post(submit))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(st)
}

/// Serve the application on `listener` until the process stops: one request per connection, and a client that does not
/// send its headers within `guard.header_timeout` is closed.
pub async fn serve(
    listener: tokio::net::TcpListener,
    mailer: Arc<dyn Mailer>,
    limits: Limits,
    guard: Guard,
) -> std::io::Result<()> {
    let router = app_with(mailer, limits, &guard);
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let router = router.clone();
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
                req.extensions_mut().insert(ConnectInfo(peer));
                let mut r = router.clone();
                async move { r.call(req.map(Body::new)).await }
            });
            let mut b = hyper::server::conn::http1::Builder::new();
            b.timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(guard.header_timeout)
                .keep_alive(false);
            let _ = b
                .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                .await;
        });
    }
}
