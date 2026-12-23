//! Properties of the signed egress policy: any change to a value the signature covers is refused; any edit of the signed text's bytes
//! is either refused or parses to the very same policy; reordering keys and reformatting parse to the same policy. `EG1_CASES` sets
//! the case count (default 2,000). Synthetic keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_egress::eval::DEV_KEY;
use entropa_egress::policy::{sign_dev, template_json, DevHashVerifier, Policy, PolicyError};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use serde_json::Value;

fn cases() -> u32 {
    std::env::var("EG1_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2_000)
}
fn runner(seed: u64) -> TestRunner {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&seed.to_le_bytes());
    TestRunner::new_with_rng(
        Config {
            cases: cases(),
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &b),
    )
}
fn parse(text: &str) -> Result<Policy, PolicyError> {
    Policy::parse(text, &DevHashVerifier::new(DEV_KEY))
}
fn signed() -> String {
    sign_dev(&template_json("api.model.example"), DEV_KEY)
}
fn same(a: &Policy, b: &Policy) -> bool {
    format!("{a:?}") == format!("{b:?}")
}

/// The paths of every scalar under the signed object, the signature left out.
fn leaves(v: &Value, path: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    match v {
        Value::Object(o) => {
            for (k, x) in o {
                if path.is_empty() && k == "signature" {
                    continue;
                }
                path.push(k.clone());
                leaves(x, path, out);
                path.pop();
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                path.push(i.to_string());
                leaves(x, path, out);
                path.pop();
            }
        }
        _ => out.push(path.clone()),
    }
}
fn at<'a>(v: &'a mut Value, path: &[String]) -> &'a mut Value {
    path.iter().fold(v, |v, k| match v {
        Value::Object(o) => o.get_mut(k).unwrap(),
        Value::Array(a) => a.get_mut(k.parse::<usize>().unwrap()).unwrap(),
        _ => unreachable!(),
    })
}

#[test]
fn pp1_any_change_to_a_signed_value_is_refused() {
    let base: Value = serde_json::from_str(&signed()).unwrap();
    let mut paths = Vec::new();
    leaves(&base, &mut Vec::new(), &mut paths);
    assert!(paths.len() > 20, "{} leaves", paths.len());
    runner(0x9901)
        .run(
            &(any::<prop::sample::Index>(), 1u64..1000, "[a-z0-9.]{0,12}"),
            |(i, n, s)| {
                let path = &paths[i.index(paths.len())];
                let mut v = base.clone();
                let leaf = at(&mut v, path);
                let changed = match leaf.clone() {
                    Value::String(old) => Value::String(if s == old {
                        format!("{old}x")
                    } else {
                        s.clone()
                    }),
                    Value::Number(old) => {
                        Value::from(old.as_u64().map_or(n, |o| o.wrapping_add(n)))
                    }
                    Value::Bool(b) => Value::Bool(!b),
                    Value::Null => Value::Bool(true),
                    _ => unreachable!(),
                };
                *leaf = changed;
                let got = parse(&v.to_string());
                prop_assert!(
                    matches!(got, Err(PolicyError::Signature)),
                    "{path:?} changed and parsed: {:?}",
                    got.map(|_| ())
                );
                Ok(())
            },
        )
        .unwrap();
}

#[test]
fn pp2_any_edit_of_the_signed_bytes_is_refused_or_parses_to_the_same_policy() {
    let text = signed();
    let base = parse(&text).unwrap();
    runner(0x9902)
        .run(
            &(any::<prop::sample::Index>(), 0u8..3, any::<u8>()),
            |(i, kind, byte)| {
                let mut b = text.clone().into_bytes();
                let at = i.index(b.len());
                match kind {
                    0 => b[at] = byte,
                    1 => b.insert(at, byte),
                    _ => {
                        b.remove(at);
                    }
                }
                let Ok(edited) = String::from_utf8(b) else {
                    return Ok(());
                };
                if let Ok(p) = parse(&edited) {
                    prop_assert!(
                        same(&p, &base),
                        "an edit at byte {at} parsed to another policy"
                    );
                }
                Ok(())
            },
        )
        .unwrap();
}

#[test]
fn pp3_reordered_and_reformatted_text_parses_to_the_same_policy() {
    let text = signed();
    let base = parse(&text).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    assert!(same(
        &parse(&serde_json::to_string_pretty(&v).unwrap()).unwrap(),
        &base
    ));
    runner(0x9903)
        .run(&any::<u64>(), |seed| {
            let Value::Object(o) = &v else { unreachable!() };
            let mut keys: Vec<(&String, &Value)> = o.iter().collect();
            let n = keys.len();
            for k in 0..n {
                keys.swap(k, (seed.rotate_left(k as u32 * 7) % n as u64) as usize);
            }
            let body: Vec<String> = keys
                .iter()
                .map(|(k, x)| format!("{}: {}", serde_json::to_string(k).unwrap(), x))
                .collect();
            let reordered = format!("{{ {} }}", body.join(",\n  "));
            prop_assert!(same(&parse(&reordered).unwrap(), &base));
            Ok(())
        })
        .unwrap();
}
