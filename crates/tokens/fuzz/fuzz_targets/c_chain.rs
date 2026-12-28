#![no_main]
//! Design C chains built by the real issuer from random root claims and up to six random narrowing blocks, verified at a random time,
//! with the root revoked or not. Design C is disabled: nothing may verify. The verifier answers so only after every other check has
//! passed, and a chain that gets that answer must be at least as narrow as the root and as every block that was appended, inside
//! its time window, for this node and with a root no longer than the lifetime cap. The claims the blocks leave are worked out here.
use entropa_core::Probe;
use entropa_tokens::*;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

const NOW: u64 = 1_800_000_000;
const CORPORA: [&str; 3] = ["a", "b", "c"];
const ACTIONS: [&str; 3] = ["lookup_clause", "search", "export"];
const TIERS: [Tier; 4] = [Tier::T0, Tier::T1, Tier::T2, Tier::T3];

fn issuer() -> &'static (Probe, Trust) {
    static I: OnceLock<(Probe, Trust)> = OnceLock::new();
    I.get_or_init(|| {
        let p = Probe::from_signing_key_hex(&"0c".repeat(32)).expect("a fixed synthetic seed");
        let mut t = Trust::default();
        t.add(&p.pubkey_hex());
        (p, t)
    })
}

// corpora are 64-hex ids (one letter repeated), actions are plain names
fn pick(mask: u8, from: &[&str]) -> Vec<String> {
    let hex = from == CORPORA;
    from.iter()
        .enumerate()
        .filter(|(i, _)| mask >> i & 1 == 1)
        .map(|(_, s)| if hex { s.repeat(64) } else { (*s).to_string() })
        .collect()
}

fn subset(a: &[String], b: &[String]) -> bool {
    a.iter().all(|x| b.contains(x))
}

struct In<'a>(&'a [u8], usize);
impl In<'_> {
    fn u8(&mut self) -> u8 {
        let b = self.0.get(self.1).copied().unwrap_or(0);
        self.1 += 1;
        b
    }
    fn u16(&mut self) -> u64 {
        u64::from(self.u8()) << 8 | u64::from(self.u8())
    }
}

fuzz_target!(|data: &[u8]| {
    let (key, trust) = issuer();
    let mut i = In(data, 0);
    let root = Claims {
        token_id: format!("{:032x}", i.u16()),
        subject: "agent-7".into(),
        tier: TIERS[i.u8() as usize % 4],
        corpora: pick(i.u8() | 1, &CORPORA),
        actions: pick(i.u8() | 1, &ACTIONS),
        spend_cap: i.u16() * 1_000,
        rate_cap: i.u16() % 1_000,
        not_before: NOW - 4_000 + i.u16() % 8_000,
        expiry: 0,
        audience: if i.u8() < 200 {
            "node-1".into()
        } else {
            "node-2".into()
        },
        parent: None,
    };
    let root = Claims {
        expiry: root.not_before + 1 + i.u16() % 6_000,
        ..root
    };
    let Ok(mut wallet) = issue_c(key, &root) else {
        return;
    };
    let mut blocks: Vec<Narrowing> = Vec::new();
    for _ in 0..(i.u8() % 7) {
        let f = i.u8();
        let n = Narrowing {
            tier: (f & 1 == 1).then(|| TIERS[i.u8() as usize % 4]),
            corpora: (f & 2 == 2).then(|| pick(i.u8(), &CORPORA)),
            actions: (f & 4 == 4).then(|| pick(i.u8(), &ACTIONS)),
            spend_cap: (f & 8 == 8).then(|| i.u16() * 1_000),
            rate_cap: (f & 16 == 16).then(|| i.u16() % 1_000),
            not_before: (f & 32 == 32).then(|| NOW - 4_000 + i.u16() % 8_000),
            expiry: (f & 64 == 64).then(|| NOW - 4_000 + i.u16() % 12_000),
        };
        if let Ok(w) = append_c(&wallet, &n) {
            wallet = w;
            blocks.push(n);
        }
    }
    let policy = Policy {
        audience: "node-1".into(),
        now: NOW - 5_000 + i.u16() % 12_000,
        ..Policy::default()
    };
    let revoked = i.u8() >= 192;
    let entries = if revoked {
        vec![(
            root.token_id.clone(),
            policy.now.saturating_sub(1),
            Reason::Compromise,
        )]
    } else {
        vec![]
    };
    let revocations = issue_revocations(key, policy.now, &entries);
    let got = verify_c(&wallet.token, trust, &policy, Some(&revocations));
    assert!(got.is_err(), "a design C token verified");
    if got.err() != Some(Deny::DesignCDisabled) {
        return;
    }
    let mut eff = root.clone();
    for b in &blocks {
        let b = b.clone();
        eff.tier = b.tier.unwrap_or(eff.tier);
        eff.corpora = b.corpora.unwrap_or(eff.corpora);
        eff.actions = b.actions.unwrap_or(eff.actions);
        eff.spend_cap = b.spend_cap.unwrap_or(eff.spend_cap);
        eff.rate_cap = b.rate_cap.unwrap_or(eff.rate_cap);
        eff.not_before = b.not_before.unwrap_or(eff.not_before);
        eff.expiry = b.expiry.unwrap_or(eff.expiry);
    }
    let c = &eff;
    assert!(!revoked, "a revoked root verified");
    assert!(
        check_narrower(&root, c).is_ok(),
        "effective claims wider than the root"
    );
    assert!(
        root.expiry - root.not_before <= policy.max_ttl,
        "root longer than the cap verified"
    );
    assert_eq!(c.audience, policy.audience);
    assert!(
        policy.now + policy.skew >= c.not_before && policy.now < c.expiry,
        "verified outside its window"
    );
    for b in &blocks {
        assert!(
            b.tier.is_none_or(|t| c.tier <= t),
            "tier wider than a block"
        );
        assert!(
            b.corpora.as_ref().is_none_or(|x| subset(&c.corpora, x)),
            "corpora wider than a block"
        );
        assert!(
            b.actions.as_ref().is_none_or(|x| subset(&c.actions, x)),
            "actions wider than a block"
        );
        assert!(
            b.spend_cap.is_none_or(|x| c.spend_cap <= x),
            "spend cap above a block"
        );
        assert!(
            b.rate_cap.is_none_or(|x| c.rate_cap <= x),
            "rate cap above a block"
        );
        assert!(
            b.not_before.is_none_or(|x| c.not_before >= x),
            "window starts before a block"
        );
        assert!(
            b.expiry.is_none_or(|x| c.expiry <= x),
            "window ends after a block"
        );
    }
});
