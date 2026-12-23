//! The writer lease against clock differences between two instances (evidence for a stated limit, not a fix). A holder writes
//! only while more than the margin is left on its own clock; a taker may write from the old expiry plus the margin on its own
//! clock. So two writers can both pass their write check at the same moment only when the taker's clock is ahead of the
//! holder's by at least 2 x margin + 1 seconds (21 s with ttl 30 and margin 10, as served), and never at 2 x margin or less.
//! In-memory object store and hand-moved clocks only.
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
/// Whether, with the taker's clock `skew` seconds ahead of the holder's, there is a moment at which the holder passes its
/// write check and then the taker, making its first attempt, takes the lease and passes its own.
fn both_write_at_some_moment(skew: u64) -> Option<u64> {
    let start = 1_000;
    let expiry = start + CFG.ttl;
    (start..=expiry + CFG.margin).find(|&t| {
        let store = Arc::new(FakeStore::default());
        let (ca, cb) = (HandClock::at(start), HandClock::at(start + skew));
        let a = lease(&store, &ca, "a");
        assert!(a.try_acquire().unwrap());
        ca.set(t);
        let a_writes = a.may_write();
        cb.set(t + skew);
        let b = lease(&store, &cb, "b");
        let b_writes = matches!(b.try_acquire(), Ok(true)) && b.may_write();
        a_writes && b_writes
    })
}

#[test]
fn ls1_two_writers_pass_together_only_when_the_clocks_differ_by_more_than_twice_the_margin() {
    for skew in 0..=2 * CFG.margin {
        assert_eq!(
            both_write_at_some_moment(skew),
            None,
            "both wrote with the clocks {skew} s apart"
        );
    }
    let at = both_write_at_some_moment(2 * CFG.margin + 1);
    assert_eq!(
        at,
        Some(1_000 + CFG.ttl - CFG.margin - 1),
        "with the clocks {} s apart both pass at the holder's last writable second",
        2 * CFG.margin + 1
    );
}
