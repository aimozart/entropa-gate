//! A lease object whose expiry lies further ahead than any honest holder writes (beyond the observer's now + ttl + margin)
//! is held for a bounded time only: counted from when this process first saw that generation of the object, a takeover may
//! write from first seen + ttl + margin, never at once. An honest holder whose clock runs fast changes the generation at every
//! renewal, so it is never taken over; an observer that restarts counts again from its restart (it waits longer, never
//! less). In-memory object store and hand-moved clocks only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_platinum::lease::{Clock, Lease, LeaseConfig, ObjectStore, StoreError};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Objects with generations: a write or delete names the generation it expects (0: the object must not exist).
#[derive(Default)]
struct FakeStore {
    objects: Mutex<HashMap<String, (Vec<u8>, u64)>>,
    next: AtomicU64,
}

impl ObjectStore for FakeStore {
    fn read(&self, name: &str) -> Result<Option<(Vec<u8>, u64)>, StoreError> {
        Ok(self.objects.lock().unwrap().get(name).cloned())
    }
    fn write_if(&self, name: &str, body: &[u8], if_generation: u64) -> Result<u64, StoreError> {
        let mut o = self.objects.lock().unwrap();
        let now = o.get(name).map_or(0, |(_, g)| *g);
        if now != if_generation {
            return Err(StoreError::Precondition);
        }
        let g = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        o.insert(name.to_string(), (body.to_vec(), g));
        Ok(g)
    }
    fn delete_if(&self, name: &str, if_generation: u64) -> Result<(), StoreError> {
        let mut o = self.objects.lock().unwrap();
        match o.get(name) {
            Some((_, g)) if *g == if_generation => {
                o.remove(name);
                Ok(())
            }
            _ => Err(StoreError::Precondition),
        }
    }
}

impl FakeStore {
    /// Another party writes the object behind the holders' backs.
    fn overwrite(&self, name: &str, body: &[u8]) {
        let g = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        self.objects
            .lock()
            .unwrap()
            .insert(name.to_string(), (body.to_vec(), g));
    }
}

#[derive(Default)]
struct HandClock(AtomicU64);
impl Clock for HandClock {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}
impl HandClock {
    fn at(t: u64) -> Arc<Self> {
        Arc::new(HandClock(AtomicU64::new(t)))
    }
    fn set(&self, t: u64) {
        self.0.store(t, Ordering::SeqCst);
    }
}

const NAME: &str = "ledger/writer-lease";
const CFG: LeaseConfig = LeaseConfig {
    ttl: 30,
    margin: 10,
};

fn lease(store: &Arc<FakeStore>, clock: &Arc<HandClock>, holder: &str) -> Lease {
    Lease::new(store.clone(), clock.clone(), NAME, holder, CFG)
}
/// Whether `l` can take the lease and write at `t`.
fn takes_and_writes(l: &Lease, clock: &HandClock, t: u64) -> bool {
    clock.set(t);
    matches!(l.try_acquire(), Ok(true)) && l.may_write()
}
const FAR: &[u8] = br#"{"holder":"x","expires_at":18446744073709551615}"#;

#[test]
fn lf1_an_expiry_no_honest_holder_writes_is_taken_over_after_a_bounded_wait() {
    let store = Arc::new(FakeStore::default());
    store.overwrite(NAME, FAR);
    let clock = HandClock::at(1_000);
    let b = lease(&store, &clock, "b");
    let bound = 1_000 + CFG.ttl + CFG.margin;
    for t in [1_000, 1_001, bound - 1] {
        assert!(
            !takes_and_writes(&b, &clock, t),
            "wrote at {t}, before the bounded wait ended"
        );
    }
    assert!(takes_and_writes(&b, &clock, bound + 1), "never taken over");
}

#[test]
fn lf2_an_honest_holder_whose_clock_runs_fast_and_keeps_renewing_is_never_taken_over() {
    let store = Arc::new(FakeStore::default());
    let (ca, cb) = (HandClock::at(100_000), HandClock::at(1_000)); // the holder is far ahead of the observer
    let a = lease(&store, &ca, "a");
    assert!(a.try_acquire().unwrap());
    let b = lease(&store, &cb, "b");
    for step in 0..200u64 {
        ca.set(100_000 + step);
        if step % (CFG.ttl - CFG.margin - 1) == 0 {
            a.renew().unwrap();
        }
        assert!(
            !takes_and_writes(&b, &cb, 1_000 + step),
            "taken over at step {step}"
        );
        assert!(a.may_write(), "the holder lost its lease at step {step}");
    }
}

#[test]
fn lf3_an_observer_that_restarts_waits_again_from_its_restart() {
    let store = Arc::new(FakeStore::default());
    store.overwrite(NAME, FAR);
    let clock = HandClock::at(1_000);
    let b = lease(&store, &clock, "b");
    assert!(!takes_and_writes(&b, &clock, 1_000));
    drop(b);
    let restart = 1_000 + CFG.ttl + CFG.margin - 5;
    let b2 = lease(&store, &clock, "b");
    assert!(!takes_and_writes(&b2, &clock, restart));
    assert!(
        !takes_and_writes(&b2, &clock, 1_000 + CFG.ttl + CFG.margin + 1),
        "the wait before the restart counted"
    );
    assert!(takes_and_writes(
        &b2,
        &clock,
        restart + CFG.ttl + CFG.margin + 1
    ));
}

#[test]
fn lf4_an_expiry_within_the_bound_is_waited_for_as_written() {
    let store = Arc::new(FakeStore::default());
    let exp = 1_000 + CFG.ttl + CFG.margin;
    store.overwrite(
        NAME,
        format!(r#"{{"holder":"x","expires_at":{exp}}}"#).as_bytes(),
    );
    let clock = HandClock::at(1_000);
    let b = lease(&store, &clock, "b");
    assert!(!takes_and_writes(&b, &clock, exp - 1));
    assert!(takes_and_writes(&b, &clock, exp + CFG.margin + 1));
}
