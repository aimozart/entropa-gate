//! The enforcement point over fuzzed requests, with real tokens (issued once with a fixed synthetic key, then used as they
//! are, with one byte changed, or replaced by fuzzed bytes) and collaborators whose answers the input chooses. For every
//! request: exactly one record is written; the record holds closed words, hashes and the clock only, and agrees with the
//! decision; an allowed request had a verifying token, the policy's yes, the egress guard's allow (when asked), a read
//! (for a corpus read) and a written record; and the request's free text never changes the decision or the record (only
//! the request hash).
#![no_main]
use entropa_core::Probe;
use entropa_tiers::{
    Decision, EgressGuard, Gate, Guard, Meter, OfflineVerifier, PolicyEngine, RecordSink, Request, Retrieval, TierRecord,
};
use entropa_tokens::{empty_revocations, issue_a, Claims, Tier, Trust};
use libfuzzer_sys::fuzz_target;
use std::cell::{Cell, RefCell};
use std::sync::OnceLock;

const NOW: u64 = 1_800_000_000;
const CORPUS: &str = "00000000000000000000000000000000000000000000000000000000000000aa";

struct Fixed {
    verifier: OfflineVerifier,
    tokens: Vec<Vec<u8>>,
}
fn fixed() -> &'static Fixed {
    static F: OnceLock<Fixed> = OnceLock::new();
    F.get_or_init(|| {
        let issuer = Probe::from_signing_key_hex(&"3c".repeat(32)).unwrap();
        let mut trust = Trust::default();
        assert!(!trust.add(&issuer.pubkey_hex()).is_empty());
        let claims = |id: u64, tier: Tier| Claims {
            token_id: format!("{id:032x}"),
            subject: "subject-1".into(),
            tier,
            corpora: vec![CORPUS.into()],
            actions: vec!["call_model".into(), "call_tool".into(), "read_corpus".into(), "tool:search".into()],
            spend_cap: 1000,
            rate_cap: 10,
            not_before: NOW - 10,
            expiry: NOW + 600,
            audience: "node-1".into(),
            parent: None,
        };
        let tokens = [Tier::T0, Tier::T1, Tier::T2, Tier::T3]
            .iter()
            .enumerate()
            .map(|(i, t)| issue_a(&issuer, &claims(i as u64 + 1, *t)).unwrap())
            .collect();
        Fixed {
            verifier: OfflineVerifier {
                trust,
                audience: "node-1".into(),
                skew: 30,
                max_ttl: 3600,
                rev_max_age: 300,
                revocations: Some(empty_revocations(&issuer, NOW)),
            },
            tokens,
        }
    })
}

struct Policy(Result<bool, String>);
impl PolicyEngine for Policy {
    fn allows(&self, _: Tier, _: entropa_tiers::Action, _: Option<&str>) -> Result<bool, String> {
        self.0.clone()
    }
    fn policy_hash(&self) -> String {
        "p".repeat(64)
    }
}
struct Egress(Result<Guard, String>, Cell<u32>);
impl EgressGuard for Egress {
    fn check(&self, _: Tier, _: &[u8]) -> Result<Guard, String> {
        self.1.set(self.1.get() + 1);
        self.0.clone()
    }
}
struct Reader(Result<Vec<u8>, String>, Cell<u32>);
impl Retrieval for Reader {
    fn read(&self, _: &str, _: &str) -> Result<Vec<u8>, String> {
        self.1.set(self.1.get() + 1);
        self.0.clone()
    }
}
struct Usage(u64, u64);
impl Meter for Usage {
    fn spent(&self, _: &str) -> u64 {
        self.0
    }
    fn calls_last_minute(&self, _: &str, _: u64) -> u64 {
        self.1
    }
}
struct Sink(bool, RefCell<Vec<TierRecord>>, Cell<u32>);
impl RecordSink for Sink {
    fn write(&self, r: &TierRecord) -> Result<(), String> {
        self.2.set(self.2.get() + 1);
        if self.0 {
            return Err("disk full".into());
        }
        self.1.borrow_mut().push(r.clone());
        Ok(())
    }
}

/// a little reader over the input
struct In<'a>(&'a [u8]);
impl In<'_> {
    fn byte(&mut self) -> u8 {
        let Some((&b, r)) = self.0.split_first() else { return 0 };
        self.0 = r;
        b
    }
    fn bytes(&mut self) -> Vec<u8> {
        let n = (self.byte() as usize).min(self.0.len());
        let (a, r) = self.0.split_at(n);
        self.0 = r;
        a.to_vec()
    }
    fn text(&mut self) -> String {
        String::from_utf8_lossy(&self.bytes()).into_owned()
    }
}

fn word(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}
fn hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fuzz_target!(|data: &[u8]| {
    let f = fixed();
    let mut i = In(data);
    let (sel, flip) = (i.byte(), i.byte());
    let mut genuine = sel % 3 != 2;
    let token = match sel % 3 {
        0 => f.tokens[usize::from(sel / 3) % 4].clone(),
        1 => {
            let mut t = f.tokens[usize::from(sel / 3) % 4].clone();
            let k = usize::from(flip) * 7 % t.len();
            t[k] ^= 1 | (flip >> 4);
            genuine = false;
            t
        }
        _ => i.bytes(),
    };
    let action = match i.byte() % 5 {
        0 => "read_corpus".to_string(),
        1 => "call_model".to_string(),
        2 => "call_tool".to_string(),
        _ => i.text(),
    };
    let corpus = match i.byte() % 3 {
        0 => Some(CORPUS.to_string()),
        1 => Some(i.text()),
        _ => None,
    };
    let tool = match i.byte() % 3 {
        0 => Some("tool:search".to_string()),
        1 => Some(i.text()),
        _ => None,
    };
    let cost = u64::from(i.byte()) * 8;
    let now = NOW + u64::from(i.byte()) * 4;
    let c = i.byte();
    let policy = match c % 3 {
        0 => Ok(true),
        1 => Ok(false),
        _ => Err("engine down".to_string()),
    };
    let egress = match (c / 3) % 3 {
        0 => Ok(Guard::Allow),
        1 => Ok(Guard::Block),
        _ => Err("guard down".to_string()),
    };
    let read = if (c / 9) % 2 == 0 { Ok(b"answer".to_vec()) } else { Err("io".to_string()) };
    let sink_fails = (c / 18) % 2 == 1;
    let (spent, calls) = (u64::from(i.byte()) * 8, u64::from(i.byte() % 16));
    let payload = i.bytes();
    let text = i.text();
    let req = Request { token, parent: None, action, corpus, tool, cost, payload, text, };

    let run = |req: &Request| {
        let (p, e, r, m, s) = (
            Policy(policy.clone()),
            Egress(egress.clone(), Cell::new(0)),
            Reader(read.clone(), Cell::new(0)),
            Usage(spent, calls),
            Sink(sink_fails, RefCell::new(vec![]), Cell::new(0)),
        );
        let g = Gate { verifier: &f.verifier, policy: &p, egress: &e, retrieval: &r, meter: &m, sink: &s };
        let o = g.decide(req, now);
        assert_eq!(s.2.get(), 1, "not exactly one record write");
        let rec = &o.record;
        if !sink_fails {
            assert_eq!(s.1.borrow().as_slice(), std::slice::from_ref(rec), "the record written is not the one returned");
        }
        let allowed = o.decision == Decision::Allowed;
        assert_eq!(rec.decision, if allowed { "allowed" } else { "denied" });
        assert_eq!(rec.label, if allowed { "token_used" } else { "token_denied" });
        match o.decision {
            Decision::Allowed => assert_eq!(rec.reason, "allowed"),
            Decision::Denied(code) => assert_eq!(rec.reason, code.as_str()),
        }
        assert!(word(&rec.reason) && word(rec.action), "{rec:?}");
        assert!(rec.tier.is_none_or(word), "{rec:?}");
        assert!(rec.token_hash.as_deref().is_none_or(hex64), "{rec:?}");
        assert!(hex64(&rec.request_hash) && rec.policy_hash == "p".repeat(64) && rec.ts == now, "{rec:?}");
        if allowed {
            assert!(genuine, "a token that is not one of the issued ones was allowed");
            assert!(!sink_fails && policy == Ok(true), "allowed without a written record or the policy's yes");
            assert!(e.1.get() == 0 || egress == Ok(Guard::Allow), "allowed over the egress guard");
            assert!(r.1.get() == 0 || read.is_ok(), "allowed over a failed read");
            assert!(rec.token_hash.is_some() && rec.tier.is_some());
        }
        o
    };
    let a = run(&req);
    if std::env::var_os("TIER_RECORD_SHOW").is_some() {
        eprintln!("decision: {:?} reason {}", a.decision, a.record.reason);
    }
    let other = Request { text: format!("{}-changed", req.text), ..req.clone() };
    let b = run(&other);
    assert_eq!(a.decision, b.decision, "the free text changed the decision");
    let mut rb = b.record.clone();
    rb.request_hash = a.record.request_hash.clone();
    assert_eq!(a.record, rb, "the free text changed the record beyond its request hash");
    assert_ne!(a.record.request_hash, b.record.request_hash, "two requests share a request hash");
});
