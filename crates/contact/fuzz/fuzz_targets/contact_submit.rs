//! Any bytes as a contact form submission (JSON) and as an X-Forwarded-For header. Invariants: validate never panics; an
//! accepted submission builds a message whose header fields (subject, Reply-To) hold no CR, LF or other control character,
//! whose subject is printable ASCII, and whose Reply-To is one address (exactly one '@', no comma, no whitespace); the client
//! key is always the rendering of an IP address.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::net::{IpAddr, Ipv4Addr};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
            if let Ok(c) = entropa_contact::validate(&v) {
                let m = entropa_contact::build_message(&c);
                for (what, h) in [("subject", &m.subject), ("reply_to", &m.reply_to)] {
                    assert!(!h.chars().any(char::is_control), "{what} holds a control character");
                }
                assert!(m.subject.chars().all(|c| c.is_ascii() && !c.is_ascii_control()));
                assert_eq!(m.reply_to.matches('@').count(), 1);
                assert!(!m.reply_to.contains(',') && !m.reply_to.chars().any(char::is_whitespace));
                assert!(m.reply_to.len() <= 254);
            }
        }
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
        let (key, _) = entropa_contact::client_key(Some(text), peer);
        let ok = match key.strip_suffix("::/64") {
            Some(prefix) => format!("{prefix}::").parse::<std::net::Ipv6Addr>().is_ok(),
            None => key.parse::<Ipv4Addr>().is_ok(),
        };
        assert!(ok, "client key {key:?} is not an address rendering");
    }
});
