//! Design A tokens against a model: random sequences of issuing roots, narrowing them, trying to narrow a child or widen a root,
//! revoking any token, and verifying any token. The model says a root verifies unless it is revoked, a child verifies with its parent
//! unless either is revoked, a child of a child is never made, and a widening is never made. `AT1_CASES` sets the scale (sequences =
//! a tenth of it, default 10,000). Synthetic keys and values only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_tokens::{
    issue_a, issue_revocations, narrow_a, verify_a, Claims, Deny, Policy, Reason, Tier, Trust,
};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed, TestRunner};

const NOW: u64 = 1_800_000_000;

fn sequences() -> u32 {
    let n: u32 = std::env::var("AT1_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(100_000);
    (n / 10).max(1)
}

#[derive(Debug, Clone)]
enum Op {
    Root,
    Narrow {
        of: usize,
        spend: u64,
        drop_action: bool,
    },
    NarrowChild {
        of: usize,
    },
    Widen {
        of: usize,
    },
    Revoke {
        which: usize,
    },
    Verify {
        which: usize,
    },
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        1 => Just(Op::Root),
        3 => (any::<usize>(), 0u64..5_000, any::<bool>()).prop_map(|(of, spend, drop_action)| Op::Narrow { of, spend, drop_action }),
        1 => any::<usize>().prop_map(|of| Op::NarrowChild { of }),
        1 => any::<usize>().prop_map(|of| Op::Widen { of }),
        1 => any::<usize>().prop_map(|which| Op::Revoke { which }),
        4 => any::<usize>().prop_map(|which| Op::Verify { which }),
    ]
}

struct Tok {
    bytes: Vec<u8>,
    id: String,
    parent: Option<usize>,
    claims: Claims,
}

fn root_claims(n: usize) -> Claims {
    Claims {
        token_id: format!("{:032x}", n + 1),
        subject: "agent-7".into(),
        tier: Tier::T2,
        corpora: vec!["a".repeat(64)],
        actions: vec!["read".into(), "search".into()],
        spend_cap: 5_000,
        rate_cap: 60,
        not_before: NOW - 10,
        expiry: NOW + 600,
        audience: "node-1".into(),
        parent: None,
    }
}

#[test]
fn cm1_design_a_chains_follow_the_model() {
    let p = Probe::spawn();
    let mut trust = Trust::default();
    trust.add(&p.pubkey_hex());
    let policy = Policy {
        audience: "node-1".into(),
        now: NOW,
        ..Policy::default()
    };
    let mut runner = TestRunner::new(Config {
        cases: sequences(),
        rng_seed: RngSeed::Fixed(0xc401),
        failure_persistence: None,
        ..Config::default()
    });
    runner
        .run(&prop::collection::vec(op(), 1..14), |ops| {
            let mut toks: Vec<Tok> = Vec::new();
            let mut revoked: Vec<String> = Vec::new();
            let mut list = issue_revocations(&p, NOW, &[]);
            let mut next_id = 0usize;
            for o in ops {
                match o {
                    Op::Root => {
                        let c = root_claims(next_id);
                        next_id += 1;
                        toks.push(Tok {
                            bytes: issue_a(&p, &c).unwrap(),
                            id: c.token_id.clone(),
                            parent: None,
                            claims: c,
                        });
                    }
                    Op::Narrow {
                        of,
                        spend,
                        drop_action,
                    } if !toks.is_empty() => {
                        let i = of % toks.len();
                        let c = Claims {
                            token_id: format!("{:032x}", 0x1000 + next_id),
                            spend_cap: spend.min(toks[i].claims.spend_cap),
                            actions: if drop_action {
                                vec!["search".into()]
                            } else {
                                toks[i].claims.actions.clone()
                            },
                            ..toks[i].claims.clone()
                        };
                        next_id += 1;
                        let got = narrow_a(&p, &toks[i].bytes, &c);
                        if toks[i].parent.is_some() {
                            // one level only: a narrowed token is not narrowed again
                            prop_assert!(got.is_err(), "a child of a child was made");
                        } else {
                            let bytes = got.unwrap();
                            let mut claims = c.clone();
                            claims.parent = Some(toks[i].id.clone());
                            toks.push(Tok {
                                bytes,
                                id: c.token_id.clone(),
                                parent: Some(i),
                                claims,
                            });
                        }
                    }
                    Op::NarrowChild { of } if !toks.is_empty() => {
                        let i = of % toks.len();
                        if toks[i].parent.is_some() {
                            let c = Claims {
                                token_id: format!("{:032x}", 0x9000 + next_id),
                                ..toks[i].claims.clone()
                            };
                            next_id += 1;
                            prop_assert!(
                                narrow_a(&p, &toks[i].bytes, &c).is_err(),
                                "a child of a child was made"
                            );
                        }
                    }
                    Op::Widen { of } if !toks.is_empty() => {
                        let i = of % toks.len();
                        let c = Claims {
                            token_id: format!("{:032x}", 0x5000 + next_id),
                            spend_cap: toks[i].claims.spend_cap + 1,
                            ..toks[i].claims.clone()
                        };
                        next_id += 1;
                        prop_assert!(
                            narrow_a(&p, &toks[i].bytes, &c).is_err(),
                            "a widening was made"
                        );
                    }
                    Op::Revoke { which } if !toks.is_empty() => {
                        let id = toks[which % toks.len()].id.clone();
                        if !revoked.contains(&id) {
                            revoked.push(id);
                        }
                        let entries: Vec<(String, u64, Reason)> = revoked
                            .iter()
                            .map(|r| (r.clone(), NOW - 5, Reason::Compromise))
                            .collect();
                        list = issue_revocations(&p, NOW, &entries);
                    }
                    Op::Verify { which } if !toks.is_empty() => {
                        let t = &toks[which % toks.len()];
                        let parent = t.parent.map(|i| toks[i].bytes.as_slice());
                        let got = verify_a(&t.bytes, &trust, &policy, Some(&list), parent);
                        let dead = revoked.contains(&t.id)
                            || t.parent.is_some_and(|i| revoked.contains(&toks[i].id));
                        if dead {
                            prop_assert_eq!(got.err(), Some(Deny::Revoked));
                        } else {
                            prop_assert!(got.is_ok(), "a live token was refused: {:?}", got.err());
                        }
                    }
                    _ => {}
                }
            }
            Ok(())
        })
        .unwrap();
}
