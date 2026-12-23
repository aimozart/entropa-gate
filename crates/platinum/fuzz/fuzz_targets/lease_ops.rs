#![no_main]
//! Up to three writers share one lease object in an in-memory store with generation preconditions. Each has its own clock, off the
//! shared time by at most twice the margin (the bound the known limits state). Random steps: time moves on, a writer ticks, takes,
//! renews, releases or asks to write, and an outsider deletes the object or rewrites it with any expiry. After every step all writers
//! are asked at the same moment: at most one may write.
use entropa_platinum::lease::{Clock, Lease, LeaseConfig, ObjectStore, StoreError};
use libfuzzer_sys::fuzz_target;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const NAME: &str = "ledger.lease";
const CFG: LeaseConfig = LeaseConfig { ttl: 30, margin: 10 };

#[derive(Default)]
struct Store {
    objects: Mutex<HashMap<String, (Vec<u8>, u64)>>,
    next: AtomicU64,
}

impl ObjectStore for Store {
    fn read(&self, name: &str) -> Result<Option<(Vec<u8>, u64)>, StoreError> {
        Ok(self.objects.lock().unwrap().get(name).cloned())
    }
    fn write_if(&self, name: &str, body: &[u8], if_generation: u64) -> Result<u64, StoreError> {
        let mut o = self.objects.lock().unwrap();
        if o.get(name).map_or(0, |(_, g)| *g) != if_generation {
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

struct Skewed {
    shared: Arc<AtomicU64>,
    ahead: u64,
}

impl Clock for Skewed {
    fn now(&self) -> u64 {
        self.shared.load(Ordering::SeqCst) + self.ahead
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&head, ops)) = data.split_first() else { return };
    let store = Arc::new(Store::default());
    let time = Arc::new(AtomicU64::new(1_800_000_000));
    let n = 2 + usize::from(head & 1);
    let writers: Vec<Lease> = (0..n)
        .map(|w| {
            let ahead = u64::from(data.get(1 + w).copied().unwrap_or(0)) % (2 * CFG.margin + 1);
            Lease::new(store.clone(), Arc::new(Skewed { shared: time.clone(), ahead }), NAME, &format!("w{w}"), CFG)
        })
        .collect();
    for op in ops.chunks_exact(2).take(64) {
        let w = &writers[op[1] as usize % n];
        match op[0] % 8 {
            0 => {
                time.fetch_add(u64::from(op[1] % 16), Ordering::SeqCst);
            }
            1 => {
                let _ = w.tick();
            }
            2 => {
                let _ = w.try_acquire();
            }
            3 => {
                let _ = w.renew();
            }
            4 => w.release(),
            5 => {
                let _ = w.may_write();
            }
            6 => {
                store.objects.lock().unwrap().remove(NAME);
            }
            _ => {
                // an outsider rewrites the object with any expiry around now
                let exp = time.load(Ordering::SeqCst) + u64::from(op[1]) - 64;
                let g = store.next.fetch_add(1, Ordering::SeqCst) + 1;
                let body = format!(r#"{{"holder":"x","expires_at":{exp}}}"#).into_bytes();
                store.objects.lock().unwrap().insert(NAME.to_string(), (body, g));
            }
        }
        let writing: Vec<usize> = (0..n).filter(|&i| writers[i].may_write()).collect();
        assert!(writing.len() <= 1, "writers {writing:?} may all write at the same moment");
    }
});
