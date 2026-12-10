//! The wired pair as a gate tier runs it, for the sealed runner (`eg1g-eval heldout-wired`): `decide` with a policy whose tiers T1 to T3
//! use the engine `allow_then_detector` and register no names, at tier T1. This is the same function the tier gate's egress adapter
//! calls; crates/tiers/tests/wired_agreement.rs checks that the two agree case by case on the dev prose sets.
use crate::decide::{decide, Conversation, Decision, Request};
use crate::eval::DEV_KEY;
use crate::policy::{sign_dev, template_json, DevHashVerifier, Policy, Tier};
use crate::record::{EvidenceRequest, RecordSink};
use std::sync::OnceLock;

/// The destination every wired case is sent to (the template policy's model host).
pub const DESTINATION: &str = "https://api.model.example/v1/chat";
/// The tier every wired case is decided at.
pub const TIER: Tier = Tier::T1;
/// The one-line description of the pipeline written into every wired report.
pub const PIPELINE: &str =
    "decide at tier T1 with engine allow_then_detector and no registered names";

struct NoRecords;
impl RecordSink for NoRecords {
    fn emit(&self, _: &EvidenceRequest) -> Result<(), String> {
        Ok(())
    }
}

/// The gate-tier policy: the shipped template with `"engine": "allow_then_detector"` on T1 to T3 and no `names`, signed with the dev key.
#[allow(clippy::expect_used)] // the template is a constant that the egress tests parse; a failure here is a programming error, not input
pub fn gate_tier_policy() -> Policy {
    let mut v: serde_json::Value =
        serde_json::from_str(&template_json("api.model.example")).expect("the template is JSON");
    for t in ["T1", "T2", "T3"] {
        v["tiers"][t]["engine"] = serde_json::json!("allow_then_detector");
    }
    Policy::parse(
        &sign_dev(&v.to_string(), DEV_KEY),
        &DevHashVerifier::new(DEV_KEY),
    )
    .expect("the gate-tier policy parses")
}

fn policy() -> &'static Policy {
    static P: OnceLock<Policy> = OnceLock::new();
    P.get_or_init(gate_tier_policy)
}

/// Decide one body through the wired path: a JSON body (`json` true) is read as JSON, as a tool call's arguments are.
pub fn decide_body(body: &[u8], json: bool) -> Decision {
    let req = Request {
        destination: DESTINATION.to_string(),
        body: body.to_vec(),
        body_is_json: json,
        attachments: vec![],
        headers: vec![],
    };
    let conv = Conversation {
        key: b"eg1g-wired".to_vec(),
        tail: String::new(),
        seen: vec![],
    };
    decide(&req, policy(), TIER, &conv, &NoRecords)
}

/// Decide one free text through the wired path (a plain text body, as the tier gate's egress adapter sends it).
pub fn decide_text(text: &str) -> Decision {
    decide_body(text.as_bytes(), false)
}
