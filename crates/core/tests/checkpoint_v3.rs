//! Checkpoint v3: the signed bytes name the ledger (a log id and a role), so a checkpoint of one ledger never verifies as one of
//! another ledger signed by the same key, and a v3 signature never verifies as a v2 one (or the reverse). Test keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::anchor::*;
use entropa_core::merkle::Hash;
use entropa_core::Probe;
use proptest::prelude::*;

fn key(b: u8) -> Probe {
    Probe::from_signing_key_hex(&hex::encode([b; 32])).unwrap()
}

const LOG_A: Hash = [0xa1; 32];
const LOG_B: Hash = [0xb2; 32];
const PREV: Hash = [0x07; 32];
const ROOT: Hash = [0x5e; 32];

fn signed(log_id: &Hash, role: &str) -> Result<CheckpointV3, entropa_core::signer::SignError> {
    sign_v3(&key(3), log_id, role, 4, &PREV, &ROOT, 9, 1_700_000_123)
}

#[test]
fn v3a_the_signed_bytes_have_the_fixed_layout() {
    let mut want = Vec::new();
    want.extend_from_slice(b"entropa-checkpoint-v3\0");
    want.extend_from_slice(&LOG_A);
    want.push(9);
    want.extend_from_slice(b"decisions");
    want.extend_from_slice(&4u64.to_be_bytes());
    want.extend_from_slice(&PREV);
    want.extend_from_slice(&ROOT);
    want.extend_from_slice(&9u64.to_be_bytes());
    want.extend_from_slice(&1_700_000_123u64.to_be_bytes());
    assert_eq!(V3_DOMAIN, b"entropa-checkpoint-v3\0");
    assert_eq!(
        digest_v3(&LOG_A, "decisions", 4, &PREV, &ROOT, 9, 1_700_000_123),
        Some(want)
    );
}

#[test]
fn v3b_the_v3_bytes_never_equal_the_v2_bytes_of_the_same_fields() {
    let v3 = digest_v3(&LOG_A, "decisions", 4, &PREV, &ROOT, 9, 1_700_000_123).unwrap_or_default();
    let v2 = digest_v2(4, &PREV, &ROOT, 9, 1_700_000_123);
    assert!(
        v3.starts_with(V3_DOMAIN),
        "the v3 bytes do not start with the v3 tag"
    );
    assert_ne!(v3, v2);
    assert!(!v2.starts_with(V3_DOMAIN));
}

#[test]
fn v3c_a_v3_signature_does_not_verify_as_v2_nor_the_reverse() {
    let k = key(3);
    let r = signed(&LOG_A, "decisions");
    assert!(r.is_ok(), "a v3 checkpoint could not be signed: {r:?}");
    let Ok(cp3) = r else { return };
    assert!(cp3.verify_signature(&k.pubkey_hex()));
    let as_v2 = CheckpointV2 {
        counter: cp3.counter,
        prev: cp3.prev,
        root: cp3.root,
        size: cp3.size,
        timestamp: cp3.timestamp,
        proposer_pubkey: cp3.proposer_pubkey.clone(),
        signature: cp3.signature.clone(),
    };
    assert!(
        !as_v2.verify_signature(&k.pubkey_hex()),
        "a v3 signature verified as v2"
    );
    let cp2 = sign_v2(&k, 4, &PREV, &ROOT, 9, 1_700_000_123).unwrap();
    let as_v3 = CheckpointV3 {
        signature: cp2.signature.clone(),
        ..cp3
    };
    assert!(
        !as_v3.verify_signature(&k.pubkey_hex()),
        "a v2 signature verified as v3"
    );
}

#[test]
fn v3d_a_checkpoint_of_one_ledger_does_not_verify_as_another_ledger_with_the_same_key() {
    let k = key(3);
    let r = signed(&LOG_A, "decisions");
    assert!(r.is_ok(), "a v3 checkpoint could not be signed: {r:?}");
    let Ok(cp) = r else { return };
    assert!(cp.verify_signature(&k.pubkey_hex()));
    let other_log = CheckpointV3 {
        log_id: LOG_B,
        ..cp.clone()
    };
    assert!(
        !other_log.verify_signature(&k.pubkey_hex()),
        "verified as another log id"
    );
    let other_role = CheckpointV3 {
        role: "evidence".into(),
        ..cp.clone()
    };
    assert!(
        !other_role.verify_signature(&k.pubkey_hex()),
        "verified as another role"
    );
    assert!(
        !cp.verify_signature(&key(4).pubkey_hex()),
        "verified under another key"
    );
}

#[test]
fn v3e_a_role_outside_the_closed_shape_is_refused() {
    for bad in [
        "",
        "Decisions",
        "de-cisions",
        "decisions ",
        "dé",
        &"a".repeat(33),
    ] {
        assert!(!role_ok(bad), "role {bad:?} accepted");
        assert_eq!(
            digest_v3(&LOG_A, bad, 1, &PREV, &ROOT, 1, 1),
            None,
            "role {bad:?} has a digest"
        );
        assert!(signed(&LOG_A, bad).is_err(), "role {bad:?} was signed");
    }
    for good in ["decisions", "evidence", "council", "work", &"a".repeat(32)] {
        assert!(role_ok(good), "role {good:?} refused");
    }
}

#[test]
fn v3f_the_chain_digest_covers_the_signed_bytes_and_the_signature() {
    let r = signed(&LOG_A, "decisions");
    assert!(r.is_ok(), "a v3 checkpoint could not be signed: {r:?}");
    let Ok(cp) = r else { return };
    let base = cp.chain_digest();
    assert_ne!(base, [0u8; 32]);
    assert_ne!(
        CheckpointV3 {
            log_id: LOG_B,
            ..cp.clone()
        }
        .chain_digest(),
        base
    );
    assert_ne!(
        CheckpointV3 {
            counter: 5,
            ..cp.clone()
        }
        .chain_digest(),
        base
    );
    let mut sig = cp.signature.clone();
    sig.replace_range(0..2, if sig.starts_with("00") { "01" } else { "00" });
    assert_ne!(
        CheckpointV3 {
            signature: sig,
            ..cp
        }
        .chain_digest(),
        base
    );
}

fn cases() -> u32 {
    std::env::var("AT1_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(5_000)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases()))]

    /// Changing any one signed input changes the signed bytes.
    #[test]
    fn v3p_any_changed_input_changes_the_digest(
        log in any::<[u8; 32]>(), counter in any::<u64>(), prev in any::<[u8; 32]>(), root in any::<[u8; 32]>(),
        size in 0usize..1 << 40, ts in any::<u64>(), which in 0usize..7, flip in 1u8..=255,
    ) {
        let base = digest_v3(&log, "evidence", counter, &prev, &root, size, ts);
        prop_assert!(base.is_some());
        let (mut l, mut c, mut p, mut r, mut s, mut t, mut role) = (log, counter, prev, root, size, ts, "evidence");
        match which {
            0 => l[0] ^= flip,
            1 => c ^= u64::from(flip),
            2 => p[31] ^= flip,
            3 => r[5] ^= flip,
            4 => s ^= usize::from(flip),
            5 => t ^= u64::from(flip),
            _ => role = "evidences",
        }
        prop_assert_ne!(digest_v3(&l, role, c, &p, &r, s, t), base);
    }
}
