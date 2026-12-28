//! The policy file reader and the witness reader are two copies of one strict JSON reader: they must answer alike.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../src/strict_json.rs"]
mod egress;
#[path = "../../witness/src/strict_json.rs"]
mod witness;

#[test]
fn sj1_both_readers_refuse_and_accept_the_same_texts() {
    let refused = [
        r#"{"a":1,"a":2}"#,
        r#"{"a":1,"\u0061":2}"#,
        r#"{"x":{"k":1,"k":1}}"#,
        r#"[{"k":1,"k":1}]"#,
        r#"{"destinations":[{"host":"reviewed.example"}],"destinations":[]}"#,
        "{\"a\" : 1,\n \"a\"\t:2}",
        "not json",
        "",
    ];
    for t in refused {
        assert!(egress::from_str(t).is_err(), "{t}");
        assert!(witness::from_str(t).is_err(), "{t}");
    }
    let accepted = [
        r#"{"a":1,"b":{"a":2},"c":[{"a":3},{"a":4}]}"#,
        r#"{"a":"x\":1,\"a\":2","b":"a"}"#,
        r#"["a","a",{"a":1}]"#,
        "{}",
    ];
    for t in accepted {
        assert_eq!(
            egress::from_str(t).unwrap(),
            witness::from_str(t).unwrap(),
            "{t}"
        );
    }
}
