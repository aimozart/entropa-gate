//! The issuer signs no licence that the checker refuses for the form of its claims. Test keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_gate::licence::{check, Claims, Policy, MAX_WINDOW_SECS, PRODUCT};
use entropa_gate::licence_issue::issue;

const FROM: u64 = 1_800_000_000;

fn good() -> Claims {
    Claims {
        product: PRODUCT.into(),
        customer_id: "cust-synthetic".into(),
        entitlements: vec!["explorer".into(), "guard".into()],
        not_before: FROM,
        expiry: FROM + 86_400,
        build_id: "build-1.0".into(),
        mark: "a".repeat(32),
    }
}

#[test]
fn li1_the_issuer_refuses_every_form_the_checker_refuses() {
    let k = Probe::spawn();
    let policy = Policy {
        now: FROM,
        tolerance_secs: 0,
        require: None,
    };
    let longest = Claims {
        expiry: FROM + MAX_WINDOW_SECS,
        ..good()
    };
    for c in [good(), longest] {
        let bytes = issue(&k, &c).expect("control: a right one is issued");
        assert_eq!(check(&bytes, &k.pubkey_hex(), &policy), Ok(c));
    }
    type Change = fn(&mut Claims);
    let bad: [(&str, Change); 14] = [
        ("another product", |c| c.product = "other".into()),
        ("ends before it begins", |c| c.expiry = c.not_before - 1),
        ("ends when it begins", |c| c.expiry = c.not_before),
        ("too long", |c| c.expiry = FROM + MAX_WINDOW_SECS + 1),
        ("no customer", |c| c.customer_id = String::new()),
        ("a line break", |c| c.customer_id = "cust\nsynthetic".into()),
        ("a zero byte", |c| c.build_id = "build\0one".into()),
        ("5000 letters", |c| c.customer_id = "a".repeat(5000)),
        ("a capital letter", |c| {
            c.customer_id = "Cust-synthetic".into()
        }),
        ("no entitlement", |c| c.entitlements = vec![]),
        ("one twice", |c| c.entitlements = vec!["guard".into(); 2]),
        ("one with a space", |c| c.entitlements = vec!["a b".into()]),
        ("no mark", |c| c.mark = String::new()),
        ("a short mark", |c| c.mark = "a".repeat(15)),
    ];
    let issued: Vec<&str> = bad
        .into_iter()
        .filter(|(_, change)| {
            let mut c = good();
            change(&mut c);
            issue(&k, &c).is_some()
        })
        .map(|(what, _)| what)
        .collect();
    assert!(issued.is_empty(), "issued: {issued:?}");
}
