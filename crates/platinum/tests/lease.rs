//! The writer lease: one writer at a time for a ledger kept on shared object storage, held by a lease object written with
//! generation preconditions. Tested against an in-memory object store and a hand-moved clock: no network.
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

#[test]
fn le1_of_two_writers_racing_for_a_free_lease_exactly_one_wins() {
    for _ in 0..200 {
        let store = Arc::new(FakeStore::default());
        let clock = HandClock::at(1_000);
        let a = Arc::new(lease(&store, &clock, "a"));
        let b = Arc::new(lease(&store, &clock, "b"));
        let (ta, tb) = (a.clone(), b.clone());
        let ja = std::thread::spawn(move || ta.try_acquire().unwrap());
        let jb = std::thread::spawn(move || tb.try_acquire().unwrap());
        let (wa, wb) = (ja.join().unwrap(), jb.join().unwrap());
        assert!(wa ^ wb, "both or neither won: a={wa} b={wb}");
        assert_eq!(a.may_write(), wa);
        assert_eq!(b.may_write(), wb);
    }
}

#[test]
fn le2_a_live_lease_is_not_taken_and_an_expired_one_is_taken_but_written_under_only_after_the_margin(
) {
    let store = Arc::new(FakeStore::default());
    let clock = HandClock::at(1_000);
    let a = lease(&store, &clock, "a");
    let b = lease(&store, &clock, "b");
    assert!(a.try_acquire().unwrap());
    clock.set(1_029);
    assert!(!b.try_acquire().unwrap(), "a live lease was taken");
    assert!(!b.may_write());
    // a stopped renewing at 1_000 (expires 1_030); b takes it after expiry but writes only from 1_030 + 10
    clock.set(1_031);
    assert!(b.try_acquire().unwrap());
    assert!(
        !b.may_write(),
        "the new holder wrote before the old holder had surely stopped"
    );
    clock.set(1_039);
    assert!(!b.may_write());
    clock.set(1_040);
    assert!(b.may_write());
}

#[test]
fn le3_a_holder_that_misses_renewals_stops_writing_before_a_newcomer_starts() {
    let store = Arc::new(FakeStore::default());
    let clock = HandClock::at(1_000);
    let a = lease(&store, &clock, "a");
    let b = lease(&store, &clock, "b");
    assert!(a.try_acquire().unwrap());
    for t in 1_000..1_100 {
        clock.set(t);
        let _ = b.try_acquire().unwrap();
        assert!(!(a.may_write() && b.may_write()), "both may write at {t}");
    }
    clock.set(1_019);
    assert!(!a.may_write());
}

#[test]
fn le4_the_margin_is_kept_at_its_boundary() {
    let store = Arc::new(FakeStore::default());
    let clock = HandClock::at(1_000);
    let a = lease(&store, &clock, "a");
    assert!(a.try_acquire().unwrap()); // expires at 1_030
    clock.set(1_019);
    assert!(a.may_write(), "11 s left is more than the margin");
    clock.set(1_020);
    assert!(!a.may_write(), "10 s left is not more than the margin");
    // a renewal moves the expiry on
    a.renew().unwrap();
    assert!(a.may_write());
    clock.set(1_039);
    assert!(a.may_write());
    clock.set(1_040);
    assert!(!a.may_write());
}

#[test]
fn le5_a_renewal_that_finds_the_lease_changed_stops_writes_for_good() {
    let store = Arc::new(FakeStore::default());
    let clock = HandClock::at(1_000);
    let a = lease(&store, &clock, "a");
    assert!(a.try_acquire().unwrap());
    store.overwrite(NAME, br#"{"holder":"x","expires_at":9999}"#);
    assert!(
        a.renew().is_err(),
        "a renewal over a changed lease succeeded"
    );
    assert!(!a.may_write());
    // it does not come back by itself: the lease is live for x
    assert!(!a.try_acquire().unwrap());
    assert!(!a.may_write());
}

#[test]
fn le6_a_released_lease_is_free_at_once_and_only_its_holder_can_release_it() {
    let store = Arc::new(FakeStore::default());
    let clock = HandClock::at(1_000);
    let a = lease(&store, &clock, "a");
    let b = lease(&store, &clock, "b");
    assert!(a.try_acquire().unwrap());
    b.release(); // b does not hold it: nothing changes
    assert!(!b.try_acquire().unwrap());
    a.release();
    assert!(!a.may_write());
    assert!(b.try_acquire().unwrap());
    assert!(
        b.may_write(),
        "a lease released (not expired) is writable at once"
    );
}

#[test]
fn le7_a_lease_object_that_does_not_read_is_never_taken() {
    let store = Arc::new(FakeStore::default());
    let clock = HandClock::at(1_000);
    store.overwrite(NAME, b"not a lease");
    let a = lease(&store, &clock, "a");
    clock.set(1_000_000);
    assert!(a.try_acquire().is_err());
    assert!(!a.may_write());
}

#[test]
fn le8_a_store_failure_is_an_error_and_never_a_lease() {
    struct Down;
    impl ObjectStore for Down {
        fn read(&self, _: &str) -> Result<Option<(Vec<u8>, u64)>, StoreError> {
            Err(StoreError::Other("unreachable".into()))
        }
        fn write_if(&self, _: &str, _: &[u8], _: u64) -> Result<u64, StoreError> {
            Err(StoreError::Other("unreachable".into()))
        }
        fn delete_if(&self, _: &str, _: u64) -> Result<(), StoreError> {
            Err(StoreError::Other("unreachable".into()))
        }
    }
    let clock = HandClock::at(1_000);
    let a = Lease::new(Arc::new(Down), clock, NAME, "a", CFG);
    assert!(a.try_acquire().is_err());
    assert!(!a.may_write());
}
