// F6: the oracles over one input to the token verifiers, shared by the fuzz target (fuzz_targets/token_verify.rs) and
// the replay test (tests/fuzz_replay_verify.rs).
//
// One fixed synthetic issuer issues three seed tokens: a design A token, a design C root, and a design C root with one
// narrowing block. Any bytes may be refused, never panic. Bytes that verify under either design must be exactly one of
// the seeds (no one can make a new token without the key, and a seed has one accepted form). A seed with one byte
// changed never verifies.

use entropa_tokens::{Claims, Narrowing, Policy, Tier, Trust};

/// The time every check runs at.
pub const NOW: u64 = 1_800_000_000;

/// The fixed issuer, its trust, the revocation list, the policy, and the seed tokens.
pub struct World {
    /// The verifier's trust (the issuer's key only).
    pub trust: Trust,
    /// An empty revocation list issued at [`NOW`].
    pub revocations: Vec<u8>,
    /// The verifier's policy.
    pub policy: Policy,
    /// The seed tokens: design A, design C root, design C with one block.
    pub seeds: Vec<Vec<u8>>,
}

fn seed_claims() -> Claims {
    Claims {
        token_id: "1".repeat(32),
        subject: "agent-7".into(),
        tier: Tier::T2,
        corpora: vec!["a".repeat(64), "b".repeat(64)],
        actions: vec!["lookup_clause".into(), "search".into()],
        spend_cap: 5_000_000,
        rate_cap: 60,
        not_before: NOW - 10,
        expiry: NOW + 600,
        audience: "node-1".into(),
        parent: None,
    }
}

/// The fixed world (made once).
pub fn world() -> &'static World {
    static W: std::sync::OnceLock<World> = std::sync::OnceLock::new();
    W.get_or_init(|| {
        let issuer = entropa_core::Probe::from_signing_key_hex(&"0b".repeat(32))
            .expect("a fixed synthetic seed");
        let mut trust = Trust::default();
        trust.add(&issuer.pubkey_hex());
        let a = entropa_tokens::issue_a(&issuer, &seed_claims()).expect("issue a design A seed");
        let root = entropa_tokens::issue_c(&issuer, &seed_claims()).expect("issue a design C seed");
        let narrowed = entropa_tokens::append_c(
            &root,
            &Narrowing {
                tier: Some(Tier::T1),
                spend_cap: Some(1_000),
                ..Narrowing::default()
            },
        )
        .expect("narrow the design C seed");
        World {
            trust,
            revocations: entropa_tokens::empty_revocations(&issuer, NOW),
            policy: Policy {
                audience: "node-1".into(),
                now: NOW,
                ..Policy::default()
            },
            seeds: vec![a, root.token, narrowed.token],
        }
    })
}

fn verifies(w: &World, bytes: &[u8]) -> bool {
    entropa_tokens::verify_a(bytes, &w.trust, &w.policy, Some(&w.revocations), None).is_ok()
        || passes_every_check_c(w, bytes)
}

/// Design C is disabled and answers so only after every other check has passed: that answer is what "verifies" means here.
fn passes_every_check_c(w: &World, bytes: &[u8]) -> bool {
    let got = entropa_tokens::verify_c(bytes, &w.trust, &w.policy, Some(&w.revocations));
    assert!(got.is_err(), "a design C token verified");
    got.is_err_and(|d| d == entropa_tokens::Deny::DesignCDisabled)
}

/// Check one input against the F6 oracles (panics on a broken oracle).
pub fn check_verify(data: &[u8]) {
    let w = world();
    if verifies(w, data) {
        assert!(
            w.seeds.iter().any(|s| s == data),
            "bytes that are not a seed token verify"
        );
    }
    if data.len() >= 3 {
        let seed = &w.seeds[usize::from(data[0]) % w.seeds.len()];
        let mut bytes = seed.clone();
        let pos =
            (usize::from(data[1]) << 8 | usize::from(data[2])).wrapping_mul(131) % bytes.len();
        bytes[pos] ^= data.get(3).copied().unwrap_or(1) | 1;
        assert!(
            !verifies(w, &bytes),
            "a seed token with byte {pos} changed verifies"
        );
    }
}
