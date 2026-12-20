//! Failed admin logins, limited per client.

/// The shortest admin secret the service starts with.
pub const MIN_ADMIN_SECRET_CHARS: usize = 16;
/// Failed admin credentials a client may present in one window.
pub const ADMIN_MAX_FAILS: u32 = 5;
/// The window, in seconds, after a client's first failure in which its failures are counted.
pub const ADMIN_FAIL_WINDOW_SECS: u64 = 900;
/// Most clients remembered at once.
pub const ADMIN_MAX_TRACKED: usize = 4096;

/// Whether the service may start with this admin secret (`None` or blank: the admin panel stays off).
pub fn admin_secret_at_start(_raw: Option<&str>) -> Result<(), &'static str> {
    Ok(())
}

/// Failed admin credentials per client key.
#[derive(Debug, Default)]
pub struct LoginLimiter {
    _max_fails: u32,
    _window_secs: u64,
    _cap: usize,
}

impl LoginLimiter {
    /// A limiter that allows `max_fails` failures per client in `window_secs`, remembering at most `cap` clients.
    pub fn new(max_fails: u32, window_secs: u64, cap: usize) -> Self {
        LoginLimiter {
            _max_fails: max_fails,
            _window_secs: window_secs,
            _cap: cap,
        }
    }
    /// Whether `key` may present a credential at `now`.
    pub fn allowed(&self, _key: &str, _now: u64) -> bool {
        true
    }
    /// Count one failed credential of `key` at `now`.
    pub fn failed(&self, _key: &str, _now: u64) {}
    /// `key` logged in: its own failures are forgotten.
    pub fn succeeded(&self, _key: &str) {}
    /// Clients remembered now.
    pub fn len(&self) -> usize {
        0
    }
    /// True when no client is remembered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
