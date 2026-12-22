//! The service's clocks: the wall clock (unix seconds) for expiries that must survive a restart, and a monotonic clock for
//! ages inside one process. In test builds a thread can set the wall clock unreadable and move the monotonic clock forward.

/// Unix seconds now.
pub(crate) fn now_secs() -> u64 {
    #[cfg(test)]
    if let Some(t) = test_clock::wall() {
        return t.unwrap_or(0);
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A monotonic instant now.
#[allow(dead_code)] // used by the cache age in the next change
pub(crate) fn mono_now() -> std::time::Instant {
    let now = std::time::Instant::now();
    #[cfg(test)]
    return now + test_clock::mono_offset();
    #[cfg(not(test))]
    now
}

/// Test builds only: this thread's clock settings.
#[cfg(test)]
pub(crate) mod test_clock {
    use std::cell::Cell;
    use std::time::Duration;

    thread_local! {
        /// `None`: the real wall clock; `Some(None)`: a wall clock that does not read; `Some(Some(t))`: fixed at `t`.
        static WALL: Cell<Option<Option<u64>>> = const { Cell::new(None) };
        static MONO: Cell<Duration> = const { Cell::new(Duration::ZERO) };
    }

    pub(crate) fn set_wall(w: Option<Option<u64>>) {
        WALL.with(|c| c.set(w));
    }

    pub(crate) fn wall() -> Option<Option<u64>> {
        WALL.with(Cell::get)
    }

    /// Move this thread's monotonic clock forward.
    pub(crate) fn advance(d: Duration) {
        MONO.with(|c| c.set(c.get() + d));
    }

    pub(crate) fn mono_offset() -> Duration {
        MONO.with(Cell::get)
    }

    /// Back to the real clocks.
    pub(crate) fn reset() {
        set_wall(None);
        MONO.with(|c| c.set(Duration::ZERO));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_thread_can_fix_or_break_its_wall_clock_and_move_its_monotonic_clock() {
        test_clock::set_wall(Some(Some(42)));
        assert_eq!(now_secs(), 42);
        let before = mono_now();
        test_clock::advance(std::time::Duration::from_secs(60));
        assert!(mono_now().duration_since(before) >= std::time::Duration::from_secs(60));
        test_clock::reset();
        assert!(now_secs() > 1_700_000_000);
    }
}
