//! A partner name reaches a storage path only when it is a plain slug ([a-z0-9-], 1 to 128 characters); anything else is
//! refused before a path or URL is built. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use entropa_api::transparency_persistence::is_valid_partner_slug;
use entropa_api::transparency_proto::ProtoState;

#[test]
fn s1_only_plain_slugs_are_valid() {
    for ok in ["acme", "acme-corp-2", "a", "0", &"a".repeat(128)] {
        assert!(is_valid_partner_slug(ok), "{ok}");
    }
    for bad in [
        "",
        "Acme",
        "a/b",
        "a/records/0",
        "a?b",
        "a#b",
        "a%2Fb",
        "..",
        "a b",
        "a\nb",
        "café",
        &"a".repeat(129),
    ] {
        assert!(!is_valid_partner_slug(bad), "{bad:?}");
    }
}

#[tokio::test]
async fn s2_ingest_refuses_a_partner_name_that_is_not_a_slug_and_saves_nothing() {
    let s = ProtoState::new();
    for bad in ["a/b", "acme/records/0", "a?pageToken=x", ""] {
        assert!(s.ingest(bad, b"x").await.is_err(), "{bad:?}");
        assert_eq!(s.saved_records(bad), 0, "{bad:?}");
        assert_eq!(s.len(bad), 0, "{bad:?}");
    }
    assert_eq!(s.partner_count(), 0);
}
