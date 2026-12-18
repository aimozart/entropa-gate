//! One writer at a time for a ledger kept on shared object storage, where file locks do not reach across machines: the
//! writer holds a lease object written only with generation preconditions (a write names the generation it expects; 0 means
//! the object must not exist), so of two writers at most one succeeds.
//!
//! A lease lasts `ttl` seconds and is renewed before that. A holder writes only while more than `margin` seconds are left
//! and the lease object still has the generation it last wrote. A writer that takes over an EXPIRED lease waits until the
//! old expiry plus the margin before its first write, so an old holder that lost the lease without noticing has stopped.
use serde_json::json;
use std::sync::{Arc, Mutex};

/// Why a store call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// The object's generation was not the one named (another writer changed it, or it exists or is gone).
    Precondition,
    /// Anything else (the store is unreachable, refused, ...).
    Other(String),
}

/// An object store with generation preconditions.
pub trait ObjectStore: Send + Sync {
    /// The object's bytes and generation, or None when there is no such object.
    fn read(&self, name: &str) -> Result<Option<(Vec<u8>, u64)>, StoreError>;
    /// Write the object if its generation is `if_generation` (0: if it does not exist); the new generation.
    fn write_if(&self, name: &str, body: &[u8], if_generation: u64) -> Result<u64, StoreError>;
    /// Delete the object if its generation is `if_generation`.
    fn delete_if(&self, name: &str, if_generation: u64) -> Result<(), StoreError>;
}

/// Seconds since the Unix epoch.
pub trait Clock: Send + Sync {
    /// The current time in whole seconds.
    fn now(&self) -> u64;
}

/// The system clock.
pub struct SystemClock;
impl Clock for SystemClock {
    fn now(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

/// How long a lease lasts and how much of it must be left to write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseConfig {
    /// Seconds a lease lasts from its last write.
    pub ttl: u64,
    /// Seconds that must be left to write, covering one append and clock differences between machines.
    pub margin: u64,
}

#[derive(Debug, Clone, Copy)]
struct Held {
    generation: u64,
    expires_at: u64,
    writable_from: u64,
}

/// One process's hold on the lease.
pub struct Lease {
    store: Arc<dyn ObjectStore>,
    clock: Arc<dyn Clock>,
    name: String,
    holder: String,
    cfg: LeaseConfig,
    held: Mutex<Option<Held>>,
    /// The generation of a lease object whose expiry no honest holder writes, and when this process first saw it.
    far: Mutex<Option<(u64, u64)>>,
}

impl Lease {
    /// `holder` names this process (a fresh random id per start); `name` is the lease object.
    pub fn new(
        store: Arc<dyn ObjectStore>,
        clock: Arc<dyn Clock>,
        name: &str,
        holder: &str,
        cfg: LeaseConfig,
    ) -> Self {
        Lease {
            store,
            clock,
            name: name.to_string(),
            holder: holder.to_string(),
            cfg,
            held: Mutex::new(None),
            far: Mutex::new(None),
        }
    }

    /// The id this process holds the lease under.
    pub fn holder(&self) -> &str {
        &self.holder
    }

    fn state(&self) -> std::sync::MutexGuard<'_, Option<Held>> {
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn body(&self, expires_at: u64) -> Vec<u8> {
        json!({"holder": self.holder, "expires_at": expires_at})
            .to_string()
            .into_bytes()
    }

    /// Take the lease if it is free or expired. Ok(true): held (now or already); Ok(false): another writer holds it or
    /// won the race; Err: the store failed or the lease object does not read (never taken then).
    pub fn try_acquire(&self) -> Result<bool, String> {
        let mut held = self.state();
        if held.is_some() {
            return Ok(true);
        }
        let now = self.clock.now();
        let expires_at = now.saturating_add(self.cfg.ttl);
        let (expected, writable_from) = match self.store.read(&self.name).map_err(text)? {
            None => (0, now),
            Some((body, generation)) => {
                let old = self.bounded_expiry(old_expiry(&body)?, generation, now);
                if old > now {
                    return Ok(false);
                }
                (generation, old.saturating_add(self.cfg.margin))
            }
        };
        match self
            .store
            .write_if(&self.name, &self.body(expires_at), expected)
        {
            Ok(generation) => {
                *held = Some(Held {
                    generation,
                    expires_at,
                    writable_from,
                });
                Ok(true)
            }
            Err(StoreError::Precondition) => Ok(false),
            Err(e) => Err(text(e)),
        }
    }

    /// Move the expiry on. A lease found changed is lost for good (writes stop at once).
    pub fn renew(&self) -> Result<(), String> {
        let mut held = self.state();
        let Some(h) = *held else {
            return Err("the lease is not held".to_string());
        };
        let expires_at = self.clock.now().saturating_add(self.cfg.ttl);
        match self
            .store
            .write_if(&self.name, &self.body(expires_at), h.generation)
        {
            Ok(generation) => {
                *held = Some(Held {
                    generation,
                    expires_at,
                    ..h
                });
                Ok(())
            }
            Err(StoreError::Precondition) => {
                *held = None;
                Err("the lease was taken by another writer".to_string())
            }
            Err(e) => Err(text(e)),
        }
    }

    /// Whether a write may start now: the lease is held, the takeover wait is over, more than the margin is left, and the
    /// lease object still has the generation this holder wrote last (read now; a failed read refuses the write).
    pub fn may_write(&self) -> bool {
        let mut held = self.state();
        let Some(h) = *held else {
            return false;
        };
        let now = self.clock.now();
        if now < h.writable_from || h.expires_at.saturating_sub(now) <= self.cfg.margin {
            return false;
        }
        match self.store.read(&self.name) {
            Ok(Some((_, generation))) if generation == h.generation => true,
            Ok(_) => {
                *held = None;
                false
            }
            Err(_) => false,
        }
    }

    /// One step of keeping the lease: renew it when held, else try to take it. Ok(true): held after the step.
    pub fn tick(&self) -> Result<bool, String> {
        if self.state().is_some() {
            self.renew().map(|()| true)
        } else {
            self.try_acquire()
        }
    }

    /// Give the lease up (after the last write): deleted only if it is still this holder's.
    pub fn release(&self) {
        if let Some(h) = self.state().take() {
            let _ = self.store.delete_if(&self.name, h.generation);
        }
    }
}

impl Lease {
    /// An expiry beyond now + ttl + margin is one no honest holder writes (it writes now + ttl): it is held only until
    /// ttl after this process first saw that generation, so a takeover writes from first seen + ttl + margin, never at once.
    /// A new generation (an honest holder renewing) counts afresh, and so does a restarted process (it waits longer, never
    /// less).
    fn bounded_expiry(&self, expiry: u64, generation: u64, now: u64) -> u64 {
        let bound = now
            .saturating_add(self.cfg.ttl)
            .saturating_add(self.cfg.margin);
        if expiry <= bound {
            return expiry;
        }
        let mut far = self
            .far
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let first = match *far {
            Some((g, t)) if g == generation => t,
            _ => {
                *far = Some((generation, now));
                now
            }
        };
        first.saturating_add(self.cfg.ttl)
    }
}

fn text(e: StoreError) -> String {
    match e {
        StoreError::Precondition => "the lease changed meanwhile".to_string(),
        StoreError::Other(m) => format!("lease store: {m}"),
    }
}

/// The expiry named in a lease object; an object that does not read is refused, never taken as free.
fn old_expiry(body: &[u8]) -> Result<u64, String> {
    let v: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| "the lease object does not read".to_string())?;
    match (
        v.get("holder").and_then(|h| h.as_str()),
        v.get("expires_at").and_then(serde_json::Value::as_u64),
    ) {
        (Some(_), Some(t)) => Ok(t),
        _ => Err("the lease object does not read".to_string()),
    }
}
