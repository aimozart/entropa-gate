//! Properties of the release envelope, and a replay of the fuzz target's seeds against the same oracles.
//! PROPTEST_CASES sets the number of cases for a larger run.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use proptest::prelude::*;

include!("../fuzz/fuzz_targets/envelope_check.rs");

fn files() -> impl Strategy<Value = Vec<(String, Vec<u8>)>> {
    proptest::collection::btree_map(
        "[A-Za-z0-9._-]{1,20}",
        proptest::collection::vec(any::<u8>(), 0..40),
        1..6,
    )
    .prop_map(|m| m.into_iter().collect())
}

#[test]
fn ev0_every_seed_is_accepted_unless_its_name_says_refused() {
    let known = Known::made();
    let mut n = 0;
    for e in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/seeds/envelope")).unwrap()
    {
        let p = e.unwrap().path();
        let refused = p
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("refused");
        assert_eq!(
            check(&known, &std::fs::read(&p).unwrap()),
            !refused,
            "{}",
            p.display()
        );
        n += 1;
    }
    assert!(n >= 4, "only {n} seeds");
}

proptest! {
    #[test]
    fn ev1_what_was_signed_verifies_in_any_order_and_no_other_set_of_files_does(files in files(), pick in any::<prop::sample::Index>(), extra in any::<u8>()) {
        let probe = Probe::from_signing_key_hex(&"2b".repeat(32)).unwrap();
        let key = probe.pubkey_hex();
        let m = manifest::build("app", "1.0", &files, "{}").unwrap();
        let env = manifest::sign(&m, &probe).unwrap();
        let ok = |f: &[(String, Vec<u8>)]| manifest::verify(&env, &key, f).is_ok();
        prop_assert!(ok(&files));
        let mut other = files.clone();
        other.reverse();
        prop_assert!(ok(&other));
        let i = pick.index(files.len());
        // one byte more, one file less, one file more, another name, two contents swapped
        let mut f = files.clone();
        f[i].1.push(extra);
        prop_assert!(!ok(&f));
        let mut f = files.clone();
        f.remove(i);
        prop_assert!(!ok(&f));
        let mut f = files.clone();
        f.push(("a-name-longer-than-twenty".into(), vec![extra]));
        prop_assert!(!ok(&f));
        let mut f = files.clone();
        f[i].0.push('x');
        prop_assert!(!ok(&f));
        let j = (i + 1) % files.len();
        if files[i].1 != files[j].1 {
            let mut f = files.clone();
            let (a, b) = (f[i].1.clone(), f[j].1.clone());
            f[i].1 = b;
            f[j].1 = a;
            prop_assert!(!ok(&f));
        }
    }

    #[test]
    fn ev2_any_text_meets_the_oracles(data in prop_oneof![proptest::collection::vec(any::<u8>(), 0..200), ".{0,200}".prop_map(String::into_bytes)]) {
        check(&Known::made(), &data);
    }
}
