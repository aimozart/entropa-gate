//! A credential cut between a JSON key and its own value reads in order in the request, so it is blocked like one cut
//! across two values. All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_egress::decide::{decide, Action};
use entropa_egress::policy::Tier;

fn action(body: &str) -> Action {
    let mut r = json_req("{}");
    r.body = body.as_bytes().to_vec();
    decide(&r, &policy(), Tier::T1, &conv(), &Mem::new()).action()
}

#[test]
fn sk1_a_cloud_key_cut_between_a_key_and_its_value_is_blocked() {
    let (a, b) = SECRET.split_at(8);
    assert_eq!(
        action(&format!(r#"["{a}","{b}"]"#)),
        Action::Block,
        "control"
    );
    assert_eq!(action(&format!(r#"{{"{a}":"{b}"}}"#)), Action::Block);
}

#[test]
fn sk2_the_same_below_another_field() {
    let (a, b) = SECRET.split_at(8);
    let body = format!(r#"{{"note":"see below","data":{{"{a}":"{b}"}}}}"#);
    assert_eq!(action(&body), Action::Block);
}

#[test]
fn sk3_ordinary_keys_and_values_stay_allowed() {
    let body = r#"{"model":"small","messages":[{"role":"user","content":"the river runs past the old mill"}]}"#;
    assert_eq!(action(body), Action::Allow);
}
