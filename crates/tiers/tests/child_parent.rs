//! A child token presented to the gate without its parent is denied (parent_missing): the gate cannot check the narrowing law without it.
//! The tokens are real; the policy engine, guards, meter and sink are the fakes of at2.rs. g2 is a DEV replica of the sealed AT4 class
//! "child token presented without its parent" (38 cases, written here, not the sealed set).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, dead_code)]
use entropa_core::Probe;
use entropa_tiers::{
    Action, Decision, DenyCode, EgressGuard, Gate, Guard, Meter, OfflineVerifier, PolicyEngine,
    RecordSink, Request, Retrieval, TierRecord,
};
use entropa_tokens::{empty_revocations, issue_a, narrow_a, Claims, Tier, Trust};
use std::cell::{Cell, RefCell};

const NOW: u64 = 1_800_000_000;
const CORPUS: &str = "00000000000000000000000000000000000000000000000000000000000000aa";
const OTHER_CORPUS: &str = "00000000000000000000000000000000000000000000000000000000000000bb";

struct Policy {
    allow: Result<bool, String>,
    calls: Cell<u32>,
}
impl PolicyEngine for Policy {
    fn allows(&self, _: Tier, _: Action, _: Option<&str>) -> Result<bool, String> {
        self.calls.set(self.calls.get() + 1);
        self.allow.clone()
    }
    fn policy_hash(&self) -> String {
        "p".repeat(64)
    }
}
struct Guarded {
    verdict: Result<Guard, String>,
    calls: Cell<u32>,
}
impl EgressGuard for Guarded {
    fn check(&self, _: Tier, _: &[u8]) -> Result<Guard, String> {
        self.calls.set(self.calls.get() + 1);
        self.verdict.clone()
    }
}
struct Reader {
    out: Result<Vec<u8>, String>,
    asked: RefCell<Vec<String>>,
}
impl Retrieval for Reader {
    fn read(&self, corpus: &str, _: &str) -> Result<Vec<u8>, String> {
        self.asked.borrow_mut().push(corpus.to_string());
        self.out.clone()
    }
}
struct Usage {
    spent: u64,
    calls: u64,
}
impl Meter for Usage {
    fn spent(&self, _: &str) -> u64 {
        self.spent
    }
    fn calls_last_minute(&self, _: &str, _: u64) -> u64 {
        self.calls
    }
}
struct Sink {
    records: RefCell<Vec<TierRecord>>,
    fail: bool,
}
impl RecordSink for Sink {
    fn write(&self, r: &TierRecord) -> Result<(), String> {
        if self.fail {
            return Err("disk full".into());
        }
        self.records.borrow_mut().push(r.clone());
        Ok(())
    }
}

struct World {
    issuer: Probe,
    verifier: OfflineVerifier,
    policy: Policy,
    guard: Guarded,
    reader: Reader,
    usage: Usage,
    sink: Sink,
}
fn world() -> World {
    let issuer = Probe::spawn();
    let mut trust = Trust::default();
    assert!(!trust.add(&issuer.pubkey_hex()).is_empty());
    let list = empty_revocations(&issuer, NOW);
    World {
        verifier: OfflineVerifier {
            trust,
            audience: "node-1".into(),
            skew: 30,
            max_ttl: 3600,
            rev_max_age: 300,
            revocations: Some(list),
        },
        issuer,
        policy: Policy {
            allow: Ok(true),
            calls: Cell::new(0),
        },
        guard: Guarded {
            verdict: Ok(Guard::Allow),
            calls: Cell::new(0),
        },
        reader: Reader {
            out: Ok(b"answer".to_vec()),
            asked: RefCell::new(vec![]),
        },
        usage: Usage { spent: 0, calls: 0 },
        sink: Sink {
            records: RefCell::new(vec![]),
            fail: false,
        },
    }
}
impl World {
    fn gate(&self) -> Gate<'_> {
        Gate {
            verifier: &self.verifier,
            policy: &self.policy,
            egress: &self.guard,
            retrieval: &self.reader,
            meter: &self.usage,
            sink: &self.sink,
        }
    }
    fn token(&self, id: u64, tier: Tier) -> Vec<u8> {
        issue_a(&self.issuer, &claims(id, tier)).unwrap()
    }
}
fn claims(id: u64, tier: Tier) -> Claims {
    Claims {
        token_id: format!("{id:032x}"),
        subject: "subject-1".into(),
        tier,
        corpora: vec![CORPUS.into()],
        actions: vec![
            "call_model".into(),
            "call_tool".into(),
            "read_corpus".into(),
            "tool:search".into(),
        ],
        spend_cap: 1000,
        rate_cap: 10,
        not_before: NOW - 10,
        expiry: NOW + 600,
        audience: "node-1".into(),
        parent: None,
    }
}
fn req(token: Vec<u8>, action: &str) -> Request {
    Request {
        token,
        action: action.into(),
        corpus: Some(CORPUS.into()),
        tool: Some("tool:search".into()),
        cost: 1,
        payload: b"hello".to_vec(),
        text: "question".into(),
        ..Request::default()
    }
}

fn token_denial(d: &Decision) -> Option<&'static str> {
    match d {
        Decision::Denied(DenyCode::Token(t)) => Some(t.as_str()),
        _ => None,
    }
}

#[test]
fn g1_the_gate_denies_a_child_without_its_parent_and_allows_it_with_its_parent() {
    let w = world();
    let parent = w.token(1, Tier::T2);
    let mut c = claims(2, Tier::T1);
    c.actions = vec!["read_corpus".into()];
    let child = narrow_a(&w.issuer, &parent, &c).unwrap();
    let mut with = req(child.clone(), "read_corpus");
    with.parent = Some(parent);
    assert_eq!(w.gate().decide(&with, NOW).decision, Decision::Allowed);
    let without = req(child, "read_corpus");
    let o = w.gate().decide(&without, NOW);
    assert_eq!(
        token_denial(&o.decision),
        Some("parent_missing"),
        "{:?}",
        o.decision
    );
}

#[test]
fn g2_dev_replica_38_children_presented_without_their_parents_are_all_denied() {
    let w = world();
    let mut denied = 0;
    for i in 0..38u64 {
        let pc = claims(1000 + i, Tier::T1);
        let parent = issue_a(&w.issuer, &pc).unwrap();
        let mut c = claims(2000 + i, Tier::T1);
        // half properly narrowed by the issuer, half widened children an issuer could sign by mistake (signed with the parent named)
        let child = if i % 2 == 0 {
            c.actions = vec!["read_corpus".into()];
            narrow_a(&w.issuer, &parent, &c).unwrap()
        } else {
            c.parent = Some(pc.token_id.clone());
            match i % 5 {
                1 => c.tier = Tier::T2,
                2 => c.spend_cap = pc.spend_cap + 1 + i,
                3 => c.rate_cap = pc.rate_cap + 1 + i,
                _ => c.expiry = pc.expiry + 1 + i,
            }
            issue_a(&w.issuer, &c).unwrap()
        };
        let o = w.gate().decide(&req(child, "read_corpus"), NOW);
        if token_denial(&o.decision) == Some("parent_missing") {
            denied += 1;
        }
    }
    assert_eq!(
        denied,
        38,
        "children accepted without their parent: {}",
        38 - denied
    );
}
