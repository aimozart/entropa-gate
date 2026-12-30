//! Test-only fault points (the `faults` feature, never in a release build): once armed with `arm(point, n)`, the process aborts
//! the n-th time the write path reaches `<point>`. The ledger stays inert: it never reads the environment; the caller arms it. Points: `after-record` and `after-checkpoint` (named by the caller), `torn-record`
//! and `torn-checkpoint` (half the line is written and synced, then the process aborts), `short-record` and `short-checkpoint`
//! (half the line is written and synced, then the write returns an error and the process goes on, like a disk that fills up). The
//! caller has two of its own, `sign-fails` and `sign-waits`.
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::OnceLock;

static ARMED: OnceLock<(String, u32)> = OnceLock::new();

/// Arm one point for the life of the process: abort the `n`-th time `point` is reached. Only the first call counts.
pub fn arm(point: &str, n: u32) {
    let _ = ARMED.set((point.to_string(), n));
}

/// True the n-th time the armed `point` is reached.
pub fn hit(point: &str) -> bool {
    static SEEN: AtomicU32 = AtomicU32::new(0);
    match ARMED.get() {
        Some((name, n)) if name == point => SEEN.fetch_add(1, Ordering::SeqCst) + 1 == *n,
        _ => false,
    }
}

/// Abort the process the n-th time the armed `point` is reached.
pub fn abort_at(point: &str) {
    if hit(point) {
        std::process::abort();
    }
}
