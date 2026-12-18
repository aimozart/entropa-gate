//! Second adversarial pass on the writer lease: what a holder does when the lease object is deleted or rewritten behind its
//! back, when its own clock jumps, when the store cannot be reached, and with a ttl or margin at its edges. In-memory
//! object store and hand-moved clocks only: no network.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_platinum::lease::{Clock, Lease, LeaseConfig, ObjectStore, StoreError};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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

/// A store that can be cut off: every call fails while `down` is set.
struct Flaky {
    inner: Arc<FakeStore>,
    down: AtomicBool,
}
impl ObjectStore for Flaky {
    fn read(&self, name: &str) -> Result<Option<(Vec<u8>, u64)>, StoreError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(StoreError::Other("unreachable".into()));
        }
        self.inner.read(name)
    }
    fn write_if(&self, name: &str, body: &[u8], if_generation: u64) -> Result<u64, StoreError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(StoreError::Other("unreachable".into()));
        }
        self.inner.write_if(name, body, if_generation)
    }
    fn delete_if(&self, name: &str, if_generation: u64) -> Result<(), StoreError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(StoreError::Other("unreachable".into()));
        }
        self.inner.delete_if(name, if_generation)
    }
}

fn lease_with(
    store: Arc<dyn ObjectStore>,
    clock: &Arc<HandClock>,
    holder: &str,
    cfg: LeaseConfig,
) -> Lease {
    Lease::new(store, clock.clone(), NAME, holder, cfg)
}
/// How many of `n` write checks the holder passes, one second apart from `from`.
fn writes(l: &Lease, clock: &HandClock, from: u64, n: u64) -> u64 {
    (0..n)
        .filter(|i| {
            clock.set(from + i);
            l.may_write()
        })
        .count() as u64
}

#[test]
fn la1_after_the_lease_object_is_deleted_the_old_holder_passes_no_write_check() {
    let store = Arc::new(FakeStore::default());
    let clock = HandClock::at(1_000);
    let a = lease_with(store.clone(), &clock, "a", CFG);
    assert!(a.try_acquire().unwrap());
    assert!(a.may_write());
    store.objects.lock().unwrap().remove(NAME);
    // measured: every check left in the held window, one per second
    let after = writes(&a, &clock, 1_000, CFG.ttl);
    assert_eq!(
        after, 0,
        "write checks passed after the lease object was deleted"
    );
    // and a new writer takes the free name at once
    let b = lease_with(store.clone(), &clock, "b", CFG);
    clock.set(1_000);
    assert!(b.try_acquire().unwrap() && b.may_write());
}

#[test]
fn la2_a_holder_whose_clock_jumps_back_stops_once_another_writer_takes_over() {
    let store = Arc::new(FakeStore::default());
    let (ca, cb) = (HandClock::at(10_000), HandClock::at(10_000));
    let a = lease_with(store.clone(), &ca, "a", CFG);
    assert!(a.try_acquire().unwrap());
    ca.set(10_000 - 5_000); // the holder's clock steps far back: its lease looks young for a long time
    cb.set(10_000 + CFG.ttl + 1);
    let b = lease_with(store.clone(), &cb, "b", CFG);
    assert!(b.try_acquire().unwrap(), "the expired lease is taken");
    assert!(
        !a.may_write(),
        "the old holder writes after another writer took over"
    );
    // a clock that jumps forward only shortens the hold
    let c3 = HandClock::at(9_000);
    let s3 = Arc::new(FakeStore::default());
    let c = lease_with(s3, &c3, "c", CFG);
    assert!(c.try_acquire().unwrap());
    c3.set(9_000 + CFG.ttl - CFG.margin);
    assert!(!c.may_write());
}

#[test]
fn la3_a_store_that_cannot_be_reached_stops_every_write_at_once() {
    let inner = Arc::new(FakeStore::default());
    let flaky = Arc::new(Flaky {
        inner,
        down: AtomicBool::new(false),
    });
    let clock = HandClock::at(1_000);
    let a = lease_with(flaky.clone(), &clock, "a", CFG);
    assert!(a.try_acquire().unwrap() && a.may_write());
    flaky.down.store(true, Ordering::SeqCst);
    assert_eq!(writes(&a, &clock, 1_000, CFG.ttl), 0);
    assert!(a.renew().is_err());
}

#[test]
fn la4_a_ttl_of_zero_or_a_margin_not_below_the_ttl_never_writes() {
    for cfg in [
        LeaseConfig { ttl: 0, margin: 0 },
        LeaseConfig {
            ttl: 10,
            margin: 10,
        },
        LeaseConfig {
            ttl: 10,
            margin: 50,
        },
    ] {
        let store = Arc::new(FakeStore::default());
        let clock = HandClock::at(1_000);
        let a = lease_with(store, &clock, "a", cfg);
        assert!(a.try_acquire().unwrap());
        assert_eq!(writes(&a, &clock, 1_000, 20), 0, "{cfg:?}");
    }
}

#[test]
fn la5_a_lease_object_rewritten_by_a_third_party_is_never_written_under() {
    // behaviour as it stands, so a later change to it is deliberate: a body that does not read keeps every writer out (fail
    // closed) until someone repairs or deletes the object by hand (writing the object needs the bucket, which is full control)
    for body in [
        &b"not json"[..],
        br#"{"expires_at":5}"#,
        br#"{"holder":"x","expires_at":"5"}"#,
    ] {
        let store = Arc::new(FakeStore::default());
        store.overwrite(NAME, body);
        let clock = HandClock::at(1_000);
        let a = lease_with(store.clone(), &clock, "a", CFG);
        for t in [1_000, 1_000_000, u64::MAX - 1] {
            clock.set(t);
            assert!(
                !matches!(a.try_acquire(), Ok(true)),
                "{}",
                String::from_utf8_lossy(body)
            );
            assert!(!a.may_write());
        }
    }
}
