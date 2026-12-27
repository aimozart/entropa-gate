//! A credential cut by a line break or a tab, and a value written as a YAML block or folded scalar under its key, are blocked.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_egress::decide::{decide, Action};
use entropa_egress::policy::Tier;

fn action(body: &str) -> Action {
    decide(&text_req(body), &policy(), Tier::T1, &conv(), &Mem::new()).action()
}

const VALUE: &str = "Zq7xR2mK9vLpT4wN";

#[test]
fn ls1_a_cloud_key_cut_by_a_line_break_or_a_tab_is_blocked() {
    let (a, b) = SECRET.split_at(8);
    for cut in ["\n", "\r\n", "\r", "\t"] {
        assert_eq!(action(&format!("{a}{cut}{b}")), Action::Block, "{cut:?}");
    }
}

#[test]
fn ls2_a_value_on_the_line_after_its_key_as_a_yaml_scalar_is_blocked() {
    for mark in ["|", "|-", ">", ">-"] {
        let body = format!("password: {mark}\n  {VALUE}\n");
        assert_eq!(action(&body), Action::Block, "{mark}");
    }
}

#[test]
fn ls3_an_assignment_cut_by_a_carriage_return_alone_is_blocked() {
    let (a, b) = VALUE.split_at(5);
    assert_eq!(action(&format!("password={a}\r{b}")), Action::Block);
}

#[test]
fn ls4_ordinary_text_with_the_same_breaks_stays_allowed() {
    for text in [
        "the river runs past\r\nthe old mill\tevery morning",
        "notes: |\n  the river runs past the old mill\n",
        "password: |\n",
    ] {
        assert_eq!(action(text), Action::Allow, "{text:?}");
    }
}
