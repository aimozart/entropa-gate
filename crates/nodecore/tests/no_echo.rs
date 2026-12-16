//! A refusal never carries text the caller sent: an unknown field is refused without its name. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_nodecore::{council_event, decision_fields, evidence_event};

const MARK: &str = "zz-caller-marker-7f3a";

#[test]
fn x1_an_unknown_field_is_refused_without_echoing_its_name() {
    let body = format!(r#"{{"{MARK}":1}}"#);
    for e in [
        decision_fields(&body, "00").unwrap_err(),
        evidence_event(&body, "00").unwrap_err(),
        council_event(&body, "00").unwrap_err(),
    ] {
        let t = e.to_string();
        assert!(t.contains("unknown field"), "{t}");
        assert!(
            !t.contains("zz-caller"),
            "the refusal echoes the caller's text: {t}"
        );
    }
}
