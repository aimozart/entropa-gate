// F7: the oracles over the gate's three untrusted inputs, shared by the fuzz target (fuzz_targets/gate_inputs.rs) and
// the replay test (tests/fuzz_replay_gate.rs). The first byte picks the input; the rest is its bytes.
//
// 0, a record request: refused when over the gate's cap; fields the node accepts encode and read back unchanged.
// 1, the config file: an accepted config keeps every documented limit; a refusal stays short.
// 2, a licence: only the seed licence, issued by a fixed synthetic key, is accepted; one byte changed is refused.

use entropa_gate::licence::{check, Claims, Policy, DEFAULT_TOLERANCE_SECS, PRODUCT};

/// The time every licence check runs at.
pub const GATE_NOW: u64 = 1_800_000_000;

/// The fixed issuer key, and its seed licence.
pub fn licence_world() -> &'static (entropa_core::Probe, Vec<u8>) {
    static W: std::sync::OnceLock<(entropa_core::Probe, Vec<u8>)> = std::sync::OnceLock::new();
    W.get_or_init(|| {
        let k = entropa_core::Probe::from_signing_key_hex(&"0d".repeat(32)).expect("a fixed synthetic seed");
        let c = Claims {
            product: PRODUCT.into(),
            customer_id: "customer-0001".into(),
            entitlements: vec!["explorer".into(), "guard".into()],
            not_before: GATE_NOW - 3600,
            expiry: GATE_NOW + 86_400,
            build_id: "build-1".into(),
            mark: "0123456789abcdef".into(),
        };
        let bytes = entropa_gate::licence_issue::issue(&k, &c).expect("issue the seed licence");
        (k, bytes)
    })
}

fn licence_policy() -> Policy {
    Policy {
        now: GATE_NOW,
        tolerance_secs: DEFAULT_TOLERANCE_SECS,
        require: None,
    }
}

fn check_request(text: &str) {
    let probe = entropa_core::Probe::from_signing_key_hex(&"0e".repeat(32)).expect("a fixed synthetic seed");
    if text.len() > entropa_gate::node::MAX_REQUEST_BYTES {
        return;
    }
    if let Ok(fields) = entropa_nodecore::decision_fields(text, &probe.pubkey_hex()) {
        let ev = entropa_ledger::Event {
            fields,
            sig: probe.sign_hex(b"fuzz"),
        };
        let enc = match entropa_ledger::encode_event(&ev) {
            Ok(t) => t,
            Err(e) => panic!("accepted request fields do not encode: {e:?}"),
        };
        assert_eq!(entropa_ledger::decode_event(&enc).expect("an encoded event decodes"), ev);
        let any = entropa_ledger::decode_any(&enc).expect("the reader of both versions decodes it");
        assert_eq!(any, entropa_ledger::AnyEvent::V1(Box::new(ev)));
    }
}

fn check_config(text: &str) {
    match entropa_gate::config::Config::parse(text) {
        Ok(c) => {
            let n = c.org_name.chars().count();
            assert!((1..=80).contains(&n) && !c.org_name.chars().any(char::is_control), "org_name out of bounds");
            assert!(c.witnesses.len() <= 16, "more than 16 witnesses");
            for w in &c.witnesses {
                assert!(
                    w.starts_with("https://") && w.len() > 8 && w.len() <= 200 && !w.chars().any(char::is_whitespace),
                    "a witness that is not a plain https URL"
                );
            }
            let a = c.accent_color.as_bytes();
            assert!(
                a.len() == 7 && a[0] == b'#' && a[1..].iter().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)),
                "accent_color is not #rrggbb in lower case"
            );
            assert!(c.tiers.len() <= 8, "more than 8 tiers");
            if let Some(l) = &c.logo_file {
                assert!(!l.is_empty() && l.len() <= 300 && !l.chars().any(char::is_control), "logo_file out of bounds");
            }
        }
        Err(e) => {
            let m = e.to_string();
            assert!(m.len() <= 200, "a config refusal of {} bytes", m.len());
        }
    }
}

fn check_licence(bytes: &[u8], mutate: Option<(usize, u8)>) {
    let (k, seed) = licence_world();
    let pk = k.pubkey_hex();
    if check(bytes, &pk, &licence_policy()).is_ok() {
        assert_eq!(bytes, seed.as_slice(), "bytes that are not the seed licence are accepted");
    }
    if let Some((pos, x)) = mutate {
        let mut b = seed.clone();
        let pos = pos % b.len();
        b[pos] ^= x | 1;
        assert!(check(&b, &pk, &licence_policy()).is_err(), "the seed licence with byte {pos} changed is accepted");
    }
}

/// Check one input against the F7 oracles (panics on a broken oracle).
pub fn check_gate(data: &[u8]) {
    let Some((&which, rest)) = data.split_first() else {
        return;
    };
    match which % 3 {
        0 => {
            if let Ok(t) = std::str::from_utf8(rest) {
                check_request(t);
            }
        }
        1 => {
            if let Ok(t) = std::str::from_utf8(rest) {
                check_config(t);
            }
        }
        _ => {
            let mutate = (rest.len() >= 3).then(|| ((usize::from(rest[0]) << 8 | usize::from(rest[1])) * 61, rest[2]));
            check_licence(rest, mutate);
        }
    }
}
