//! The visitor's email becomes the Reply-To header of the forwarded message, so it must be one address: a comma (the separator of an
//! address list) is refused. Ordinary addresses keep working. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_contact::*;
use serde_json::json;

fn with_email(e: &str) -> serde_json::Value {
    json!({"name":"Jane Recruiter","email":e,"reason":"Hiring inquiry","message":"Hello there","website":""})
}

#[test]
fn el1_an_email_with_a_comma_is_refused() {
    let accepted: Vec<&str> = [
        "x@example.com,z",
        "x,y@example.com",
        "jane@example.com,",
        ",jane@example.com",
    ]
    .into_iter()
    .filter(|e| validate(&with_email(e)).is_ok())
    .collect();
    assert!(accepted.is_empty(), "accepted: {accepted:?}");
}

#[test]
fn el2_ordinary_addresses_are_still_accepted() {
    for e in [
        "jane@example.com",
        "jane.doe+hiring@mail.example.co.uk",
        "j_doe-1@example.org",
    ] {
        assert_eq!(validate(&with_email(e)).unwrap().email, e);
    }
}
