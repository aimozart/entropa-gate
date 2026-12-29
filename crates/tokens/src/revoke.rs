//! Signed revocation lists. Fail closed: no list, an unsigned or untrusted list, or a list older than the maximum age denies everything.

use crate::canon::{parse, write, Json};
use crate::claims::is_hex;
use crate::verify::{digest, sig_ok, Deny, Policy, Trust};
use entropa_core::Probe;
use std::collections::BTreeMap;

/// The most issuer keys a [`RevocationsSeen`] remembers; a list from one more is refused (fail closed).
pub const MAX_ISSUERS_SEEN: usize = 1024;

/// In memory only: the newest revocation list accepted from each issuer key, so a verifier that holds one refuses a list
/// older than one it has already accepted (a list from the same key that drops a newer revocation). Nothing is kept across a
/// restart. The stateless `verify_a` and `verify_c` do not use it; `verify_a_seen` and `verify_c_seen` do.
#[derive(Debug, Default)]
pub struct RevocationsSeen {
    newest: std::sync::Mutex<BTreeMap<String, u64>>,
}

impl RevocationsSeen {
    /// Take in a list from `key_id` issued at `issued_at`: refused (`RevocationStale`) when it is older than the newest one
    /// already taken from that key (an equal time is taken), and refused (`RevocationInvalid`) when the record cannot be read
    /// or would hold more than [`MAX_ISSUERS_SEEN`] keys. The one rule every holder of a record uses.
    pub fn admit(&self, key_id: &str, issued_at: u64) -> Result<(), Deny> {
        let bad = Deny::RevocationInvalid;
        // a record that cannot be read (a holder panicked) refuses: fail closed
        let Ok(mut newest) = self.newest.lock() else {
            return Err(bad);
        };
        match newest.get(key_id) {
            Some(&n) if issued_at < n => return Err(Deny::RevocationStale),
            Some(_) => {}
            None if newest.len() >= MAX_ISSUERS_SEEN => return Err(bad),
            None => {}
        }
        newest.insert(key_id.to_string(), issued_at);
        Ok(())
    }

    /// The newest issue time taken from each key, sorted by key (to keep the record outside the process).
    pub fn newest(&self) -> Result<Vec<(String, u64)>, Deny> {
        let newest = self.newest.lock().map_err(|_| Deny::RevocationInvalid)?;
        Ok(newest.iter().map(|(k, t)| (k.clone(), *t)).collect())
    }
}

/// The key id and issue time a revocation list names, read from its exact text (the canonical form, the closed shape, at
/// most [`MAX_LIST_BYTES`]) without checking its signature or its age; `None` for anything else.
pub fn revocation_list_stamp(bytes: &[u8]) -> Option<(String, u64)> {
    if bytes.len() > MAX_LIST_BYTES {
        return None;
    }
    let j = parse(bytes).ok()?;
    if write(&j) != bytes
        || !j.has_exactly(&["entries", "issued_at", "key_id", "kind", "sig", "v"])
        || j.get("v").and_then(Json::as_u64) != Some(1)
        || j.get("kind").and_then(Json::as_str) != Some("revocations")
    {
        return None;
    }
    let kid = j.get("key_id").and_then(Json::as_str)?;
    let issued_at = j.get("issued_at").and_then(Json::as_u64)?;
    Some((kid.to_string(), issued_at))
}

/// Largest revocation list accepted (bytes).
pub const MAX_LIST_BYTES: usize = 64 * 1024;

/// Why a token was revoked (closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The token or its key is believed stolen.
    Compromise,
    /// The holder asked for it.
    Requested,
    /// A new token replaces it.
    Superseded,
}

impl Reason {
    fn as_str(self) -> &'static str {
        match self {
            Reason::Compromise => "compromise",
            Reason::Requested => "requested",
            Reason::Superseded => "superseded",
        }
    }
    fn parse(s: &str) -> Option<Reason> {
        match s {
            "compromise" => Some(Reason::Compromise),
            "requested" => Some(Reason::Requested),
            "superseded" => Some(Reason::Superseded),
            _ => None,
        }
    }
}

fn message(issued_at: u64, key_id: &str, entries: &[(String, u64, Reason)]) -> Json {
    Json::Object(vec![
        (
            "entries".into(),
            Json::Array(
                entries
                    .iter()
                    .map(|(id, at, r)| {
                        Json::Object(vec![
                            ("reason".into(), Json::Str(r.as_str().into())),
                            ("revoked_at".into(), Json::Num(*at)),
                            ("token_id".into(), Json::Str(id.clone())),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("issued_at".into(), Json::Num(issued_at)),
        ("key_id".into(), Json::Str(key_id.into())),
        ("kind".into(), Json::Str("revocations".into())),
        ("v".into(), Json::Num(1)),
    ])
}

/// Sign a revocation list (entries are sorted by token id).
pub fn issue_revocations(
    signer: &Probe,
    issued_at: u64,
    entries: &[(String, u64, Reason)],
) -> Vec<u8> {
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let kid = crate::verify::key_id_of(&signer.pubkey_hex()).unwrap_or_default();
    let msg = message(issued_at, &kid, &sorted);
    let sig = signer.sign_hex(&digest("revocations", &write(&msg)));
    let Json::Object(mut o) = msg else {
        return Vec::new();
    };
    o.push(("sig".into(), Json::Str(sig)));
    write(&Json::Object(o))
}

/// A signed list with no entries.
pub fn empty_revocations(signer: &Probe, issued_at: u64) -> Vec<u8> {
    issue_revocations(signer, issued_at, &[])
}

/// The key id and issue time of a list that a key in `trust` signed; `None` for anything else. Its age is not judged here:
/// a holder checks this before it keeps a list, and the age is judged when the list is used.
pub fn signed_revocation_list_stamp(bytes: &[u8], trust: &Trust) -> Option<(String, u64)> {
    read_signed(bytes, trust).ok().map(|(k, t, _)| (k, t))
}

/// A list's form, shape and signature: its key id, issue time and revoked token ids.
fn read_signed(bytes: &[u8], trust: &Trust) -> Result<(String, u64, Vec<String>), Deny> {
    let bad = Deny::RevocationInvalid;
    if bytes.len() > MAX_LIST_BYTES {
        return Err(bad);
    }
    let j = parse(bytes).map_err(|_| bad)?;
    if write(&j) != bytes {
        return Err(bad);
    }
    if !j.has_exactly(&["entries", "issued_at", "key_id", "kind", "sig", "v"]) {
        return Err(bad);
    }
    if j.get("v").and_then(Json::as_u64) != Some(1)
        || j.get("kind").and_then(Json::as_str) != Some("revocations")
    {
        return Err(bad);
    }
    let kid = j.get("key_id").and_then(Json::as_str).ok_or(bad)?;
    let issued_at = j.get("issued_at").and_then(Json::as_u64).ok_or(bad)?;
    let sig = j.get("sig").and_then(Json::as_str).ok_or(bad)?;
    let pk = trust.get(kid).ok_or(bad)?;
    let mut entries: Vec<(String, u64, Reason)> = Vec::new();
    let Some(Json::Array(list)) = j.get("entries") else {
        return Err(bad);
    };
    for e in list {
        if !e.has_exactly(&["reason", "revoked_at", "token_id"]) {
            return Err(bad);
        }
        let id = e.get("token_id").and_then(Json::as_str).ok_or(bad)?;
        let at = e.get("revoked_at").and_then(Json::as_u64).ok_or(bad)?;
        let reason = e
            .get("reason")
            .and_then(Json::as_str)
            .and_then(Reason::parse)
            .ok_or(bad)?;
        if !is_hex(id, 32) || entries.last().is_some_and(|l| l.0.as_str() >= id) {
            return Err(bad);
        }
        entries.push((id.to_string(), at, reason));
    }
    let msg = message(issued_at, kid, &entries);
    if !sig_ok(pk, &digest("revocations", &write(&msg)), sig) {
        return Err(bad);
    }
    let ids = entries.into_iter().map(|e| e.0).collect();
    Ok((kid.to_string(), issued_at, ids))
}

/// Read and check a list; returns the revoked token ids.
pub(crate) fn read_revocations(
    bytes: &[u8],
    trust: &Trust,
    p: &Policy,
    seen: Option<&RevocationsSeen>,
) -> Result<Vec<String>, Deny> {
    let (kid, issued_at, ids) = read_signed(bytes, trust)?;
    if issued_at > p.now.saturating_add(p.skew) {
        return Err(Deny::RevocationInvalid);
    }
    if p.now.saturating_sub(issued_at) > p.rev_max_age {
        return Err(Deny::RevocationStale);
    }
    if let Some(seen) = seen {
        seen.admit(&kid, issued_at)?;
    }
    Ok(ids)
}

/// Fail-closed revocation check for a set of token ids (the token, its parent, its root).
pub(crate) fn check_revocation(
    ids: &[&str],
    list: Option<&[u8]>,
    trust: &Trust,
    p: &Policy,
    seen: Option<&RevocationsSeen>,
) -> Result<(), Deny> {
    let bytes = list.ok_or(Deny::RevocationMissing)?;
    let revoked = read_revocations(bytes, trust, p, seen)?;
    if ids.iter().any(|id| revoked.iter().any(|r| r == id)) {
        return Err(Deny::Revoked);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod seen_tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn policy() -> Policy {
        Policy {
            audience: "node-1".into(),
            now: NOW,
            skew: 30,
            max_ttl: 3600,
            rev_max_age: 300,
        }
    }

    #[test]
    fn rs1_a_poisoned_record_refuses_the_list_and_does_not_panic() {
        let k = Probe::spawn();
        let mut trust = Trust::default();
        trust.add(&k.pubkey_hex());
        let seen = std::sync::Arc::new(RevocationsSeen::default());
        let s2 = seen.clone();
        let _ = std::thread::spawn(move || {
            let _held = s2.newest.lock().unwrap();
            panic!("a holder of the record failed");
        })
        .join();
        assert!(seen.newest.is_poisoned());
        let list = issue_revocations(&k, NOW, &[]);
        assert_eq!(
            read_revocations(&list, &trust, &policy(), Some(&seen)),
            Err(Deny::RevocationInvalid),
            "a record that cannot be read refuses (fail closed)"
        );
    }

    #[test]
    fn rs2_a_list_from_one_issuer_key_more_than_the_cap_is_refused() {
        let k = Probe::spawn();
        let mut trust = Trust::default();
        let kid = trust.add(&k.pubkey_hex());
        let seen = RevocationsSeen::default();
        {
            let mut m = seen.newest.lock().unwrap();
            for i in 0..MAX_ISSUERS_SEEN {
                m.insert(format!("other-issuer-{i}"), NOW);
            }
        }
        let list = issue_revocations(&k, NOW, &[]);
        assert_eq!(
            read_revocations(&list, &trust, &policy(), Some(&seen)),
            Err(Deny::RevocationInvalid),
            "the record is full: a new issuer key is refused"
        );
        assert!(!seen.newest.lock().unwrap().contains_key(&kid));
        // a key already in the record is still judged as before
        seen.newest.lock().unwrap().remove("other-issuer-0");
        assert!(read_revocations(&list, &trust, &policy(), Some(&seen)).is_ok());
        assert_eq!(seen.newest.lock().unwrap().get(&kid), Some(&NOW));
        let full = issue_revocations(&k, NOW + 1, &[]);
        assert!(read_revocations(&full, &trust, &policy(), Some(&seen)).is_ok());
    }
}
