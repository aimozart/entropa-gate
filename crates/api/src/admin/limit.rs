//! Failed admin logins, limited per client.
//!
//! A client is keyed as the contact service keys it (the rightmost `X-Forwarded-For` entry outside Google's own ranges, else the
//! connection's address). After `ADMIN_MAX_FAILS` failed admin credentials (a wrong login secret, bearer token or session cookie) within
//! `ADMIN_FAIL_WINDOW_SECS` of its first failure, a client is refused without its credential being checked until that window ends. At
//! most `ADMIN_MAX_TRACKED` clients are remembered; when the table is full, expired entries go first, then the oldest.
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// The shortest admin secret the service starts with.
pub const MIN_ADMIN_SECRET_CHARS: usize = 16;
/// Failed admin credentials a client may present in one window.
pub const ADMIN_MAX_FAILS: u32 = 5;
/// The window, in seconds, after a client's first failure in which its failures are counted.
pub const ADMIN_FAIL_WINDOW_SECS: u64 = 900;
/// Most clients remembered at once.
pub const ADMIN_MAX_TRACKED: usize = 4096;

/// Whether the service may start with this admin secret (`None` or blank: the admin panel stays off). A secret shorter than
/// `MIN_ADMIN_SECRET_CHARS` characters is refused; the error never holds the secret.
pub fn admin_secret_at_start(raw: Option<&str>) -> Result<(), &'static str> {
    match raw {
        Some(s) if !s.trim().is_empty() && s.chars().count() < MIN_ADMIN_SECRET_CHARS => {
            Err("ENTROPA_ADMIN_SECRET is shorter than 16 characters: refusing to start")
        }
        _ => Ok(()),
    }
}

/// The admin secret in force, from the value `usable_secret` gave: at least `MIN_ADMIN_SECRET_CHARS` characters (a shorter one leaves
/// the panel off).
pub(crate) fn long_enough(secret: Option<String>) -> Option<String> {
    secret.filter(|s| s.chars().count() >= MIN_ADMIN_SECRET_CHARS)
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    first: u64,
    fails: u32,
}

/// Failed admin credentials per client key.
#[derive(Debug, Default)]
pub struct LoginLimiter {
    max_fails: u32,
    window_secs: u64,
    cap: usize,
    map: Mutex<HashMap<String, Entry>>,
}

impl LoginLimiter {
    /// A limiter that allows `max_fails` failures per client in `window_secs`, remembering at most `cap` clients.
    pub fn new(max_fails: u32, window_secs: u64, cap: usize) -> Self {
        LoginLimiter {
            max_fails,
            window_secs,
            cap,
            map: Mutex::new(HashMap::new()),
        }
    }
    fn live(&self, e: &Entry, now: u64) -> bool {
        now < e.first.saturating_add(self.window_secs)
    }
    /// Whether `key` may present a credential at `now`. A poisoned table refuses (fail closed).
    pub fn allowed(&self, key: &str, now: u64) -> bool {
        let Ok(m) = self.map.lock() else {
            return false;
        };
        m.get(key)
            .is_none_or(|e| !self.live(e, now) || e.fails < self.max_fails)
    }
    /// Count one failed credential of `key` at `now`.
    pub fn failed(&self, key: &str, now: u64) {
        if self.cap == 0 {
            return;
        }
        let Ok(mut m) = self.map.lock() else {
            return;
        };
        match m.get_mut(key) {
            Some(e) if self.live(e, now) => {
                e.fails = e.fails.saturating_add(1);
                return;
            }
            Some(e) => {
                *e = Entry {
                    first: now,
                    fails: 1,
                };
                return;
            }
            None => {}
        }
        if m.len() >= self.cap {
            let w = self.window_secs;
            m.retain(|_, e| now < e.first.saturating_add(w));
        }
        while m.len() >= self.cap {
            let Some(oldest) = m
                .iter()
                .min_by_key(|(_, e)| e.first)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            m.remove(&oldest);
        }
        m.insert(
            key.to_string(),
            Entry {
                first: now,
                fails: 1,
            },
        );
    }
    /// `key` logged in: its own failures are forgotten.
    pub fn succeeded(&self, key: &str) {
        if let Ok(mut m) = self.map.lock() {
            m.remove(key);
        }
    }
    /// Clients remembered now.
    pub fn len(&self) -> usize {
        self.map.lock().map_or(0, |m| m.len())
    }
    /// True when no client is remembered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The one limiter of this process.
pub(crate) fn limiter() -> &'static LoginLimiter {
    static L: OnceLock<LoginLimiter> = OnceLock::new();
    L.get_or_init(|| LoginLimiter::new(ADMIN_MAX_FAILS, ADMIN_FAIL_WINDOW_SECS, ADMIN_MAX_TRACKED))
}

/// The client key of a request (see the module doc); without a connection address, the unspecified address stands in.
pub(crate) fn client_of(
    headers: &axum::http::HeaderMap,
    peer: Option<std::net::SocketAddr>,
) -> String {
    // one unreadable line makes the whole header unusable: dropping it would promote a line the client wrote
    let forwarded: Option<Vec<&str>> = headers
        .get_all("x-forwarded-for")
        .iter()
        .map(|v| v.to_str().ok())
        .collect();
    let joined = forwarded.filter(|f| !f.is_empty()).map(|f| f.join(","));
    let xff = joined.as_deref();
    let ip = peer.map_or(std::net::IpAddr::from([0, 0, 0, 0]), |p| p.ip());
    entropa_contact::client_key(xff, ip).0
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod forwarded_tests {
    use super::client_of;
    use axum::http::{HeaderMap, HeaderValue};

    #[test]
    fn an_unreadable_forwarded_for_line_is_never_dropped_to_promote_an_earlier_one() {
        let peer = "203.0.113.7:4000".parse().unwrap();
        let mut h = HeaderMap::new();
        h.append("x-forwarded-for", HeaderValue::from_static("198.51.100.1"));
        h.append(
            "x-forwarded-for",
            HeaderValue::from_bytes(b"\xc3\xa9, 198.51.100.2").unwrap(),
        );
        assert_eq!(client_of(&h, Some(peer)), "203.0.113.7");
    }
}
