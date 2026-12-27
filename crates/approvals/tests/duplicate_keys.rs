//! An approval event with a repeated key must be refused: the reader keeps only the last value, so the first is carried along
//! unread. All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use entropa_approvals::*;

#[test]
fn dk4_an_approval_event_with_a_repeated_key_is_refused() {
    let f = fx();
    let payload = must(encode(&f.request(ActionClass::Delete, "s", NOW, 86_400)));
    assert!(decode(&payload).is_ok());
    let hidden = format!(
        "{{\"type\":\"synthetic free text that no field allows\",{}",
        &payload[1..]
    );
    assert!(decode(&hidden).is_err());
}
