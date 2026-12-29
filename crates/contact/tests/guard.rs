//! Who a client is, how much one client may send, how much the service remembers, and how long it waits for a slow client.
//! Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_contact::*;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Fake {
    sent: Mutex<Vec<Message>>,
}
impl Mailer for Fake {
    fn send(&self, m: &Message) -> Result<(), String> {
        self.sent.lock().unwrap().push(m.clone());
        Ok(())
    }
}

const GOOD: &str = r#"{"name":"Jane Recruiter","email":"jane@example.com","reason":"Hiring inquiry","message":"Hello there","website":""}"#;
const PEER: &str = "10.0.0.9";

fn peer() -> IpAddr {
    PEER.parse().unwrap()
}

/// Serve with `serve` (the function the binary uses) on a free local port.
fn start(limits: Limits, guard: Guard) -> (u16, Arc<Fake>) {
    let f = Arc::new(Fake::default());
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let port = l.local_addr().unwrap().port();
    let mailer = f.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::from_std(l).unwrap();
            let _ = serve(l, mailer, limits, guard).await;
        });
    });
    (port, f)
}

fn post(port: u16, xff: Option<&str>, body: &str) -> u16 {
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let xff = xff.map_or(String::new(), |v| format!("X-Forwarded-For: {v}\r\n"));
    let req = format!("POST /api/contact HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{xff}Content-Length: {}\r\nContent-Type: application/json\r\n\r\n{body}", body.len());
    c.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = c.read_to_string(&mut out);
    out.split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

// ---- F1: the client is the address the trusted proxy saw, never a value the client wrote ----

#[test]
fn c1_the_client_key_is_the_rightmost_forwarded_entry_outside_google_own_ranges() {
    // Google's front ends append on the right: the visitor's address, then (through the site) the hosting proxy's own address;
    // everything to the left of the visitor's entry was written by the client
    assert_eq!(
        client_key(Some("6.6.6.6, 4.4.4.4"), peer()),
        ("4.4.4.4".to_string(), KeyClass::Visitor)
    );
    assert_eq!(
        client_key(Some("6.6.6.6,4.4.4.4,66.249.84.229"), peer()),
        ("4.4.4.4".to_string(), KeyClass::Visitor)
    );
    // no header: the connection's own address
    assert_eq!(
        client_key(None, peer()),
        (PEER.to_string(), KeyClass::Fallback)
    );
    // an entry that is not an address where the visitor's should be: the connection's own address
    assert_eq!(
        client_key(Some("6.6.6.6, not-an-ip"), peer()),
        (PEER.to_string(), KeyClass::Fallback)
    );
    // one IPv6 /64 is one client (a host can take any address in its /64); a mapped IPv4 address is that IPv4 address
    assert_eq!(
        client_key(Some("2001:db8:1:2::1"), peer()).0,
        client_key(Some("2001:db8:1:2:ffff::9"), peer()).0
    );
    assert_ne!(
        client_key(Some("2001:db8:1:2::1"), peer()).0,
        client_key(Some("2001:db8:1:3::1"), peer()).0
    );
    assert_eq!(client_key(Some("::ffff:4.4.4.4"), peer()).0, "4.4.4.4");
}

#[test]
fn c2_a_client_that_rewrites_the_leftmost_forwarded_entry_is_still_one_client() {
    let (p, f) = start(
        Limits {
            per_ip_per_hour: 3,
            daily_cap: 100,
        },
        Guard::default(),
    );
    for i in 0..3 {
        assert_eq!(post(p, Some(&format!("9.9.9.{i}, 4.4.4.4")), GOOD), 200);
    }
    assert_eq!(post(p, Some("9.9.9.200, 4.4.4.4"), GOOD), 429);
    assert_eq!(post(p, Some("9.9.9.201, 4.4.4.5"), GOOD), 200);
    assert_eq!(f.sent.lock().unwrap().len(), 4);
}

#[test]
fn c3_one_client_cannot_use_the_whole_daily_cap() {
    let c = Clients::new(
        Limits {
            per_ip_per_hour: 50,
            daily_cap: 50,
        },
        10,
    );
    let t = Instant::now();
    for i in 0..10 {
        assert!(c.allow("4.4.4.4", t + Duration::from_secs(i)), "{i}");
    }
    assert!(!c.allow("4.4.4.4", t + Duration::from_secs(11)));
    // an hour later the hourly limit has passed, but the daily share of that client has not
    assert!(!c.allow("4.4.4.4", t + Duration::from_secs(3700)));
    assert!(c.allow("4.4.4.5", t + Duration::from_secs(12)));
    // the service's own share per client is well under its daily cap
    assert!(Guard::default().per_ip_per_day <= 10);
}

#[test]
fn c4_the_binary_has_no_proxy_count_setting() {
    // the client is found from Google's own address ranges; a CONTACT_TRUSTED_HOPS left in a deploy is not read
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-contact"))
        .env_clear()
        .env("CONTACT_TRUSTED_HOPS", "one")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("CONTACT_TRUSTED_HOPS"), "{err}");
    assert!(err.contains("GMAIL_SA_KEY"), "{err}");
}

// ---- F2: what the service remembers about clients is bounded ----

#[test]
fn c5_a_refused_submission_is_not_remembered() {
    let c = Clients::new(
        Limits {
            per_ip_per_hour: 3,
            daily_cap: 5,
        },
        10,
    );
    let t = Instant::now();
    for i in 0..5 {
        assert!(c.allow(&format!("1.0.0.{i}"), t));
    }
    for i in 0..10_000u32 {
        assert!(!c.allow(&format!("2.{}.{}.{}", i >> 16, (i >> 8) & 255, i & 255), t));
    }
    assert!(c.tracked() <= 5, "{} clients remembered", c.tracked());
}

#[test]
fn c6_a_client_is_forgotten_a_day_after_its_last_submission() {
    let c = Clients::new(
        Limits {
            per_ip_per_hour: 3,
            daily_cap: 100,
        },
        10,
    );
    let t = Instant::now();
    assert!(c.allow("1.1.1.1", t));
    assert!(c.allow("2.2.2.2", t + Duration::from_secs(25 * 3600)));
    assert_eq!(c.tracked(), 1);
}

#[test]
fn c7_the_number_of_clients_remembered_has_a_hard_cap() {
    let c = Clients::new(
        Limits {
            per_ip_per_hour: 1,
            daily_cap: usize::MAX,
        },
        1,
    );
    let t = Instant::now();
    for i in 0..(MAX_TRACKED as u32 + 100) {
        let _ = c.allow(&format!("3.{}.{}.{}", i >> 16, (i >> 8) & 255, i & 255), t);
    }
    assert!(
        c.tracked() <= MAX_TRACKED,
        "{} clients remembered",
        c.tracked()
    );
}

// ---- F3: a slow client is not waited for without end ----

fn quick() -> Guard {
    Guard {
        header_timeout: Duration::from_millis(300),
        body_timeout: Duration::from_millis(300),
        ..Guard::default()
    }
}

#[test]
fn c8_a_client_that_stops_inside_its_headers_is_closed() {
    let (p, _) = start(
        Limits {
            per_ip_per_hour: 3,
            daily_cap: 100,
        },
        quick(),
    );
    let mut c = TcpStream::connect(("127.0.0.1", p)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    c.write_all(b"POST /api/contact HTTP/1.1\r\nHost: x\r\n")
        .unwrap();
    let t = Instant::now();
    let mut buf = [0u8; 256];
    let r = c.read(&mut buf);
    assert!(
        t.elapsed() < Duration::from_secs(3),
        "still open after {:?} ({r:?})",
        t.elapsed()
    );
}

#[test]
fn c9_a_client_that_stops_inside_its_body_gets_408() {
    let (p, f) = start(
        Limits {
            per_ip_per_hour: 3,
            daily_cap: 100,
        },
        quick(),
    );
    let mut c = TcpStream::connect(("127.0.0.1", p)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    c.write_all(b"POST /api/contact HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 200\r\nContent-Type: application/json\r\n\r\n{\"name\":")
        .unwrap();
    let t = Instant::now();
    let mut out = String::new();
    let _ = c.read_to_string(&mut out);
    assert!(
        t.elapsed() < Duration::from_secs(3),
        "waited {:?}",
        t.elapsed()
    );
    assert!(out.starts_with("HTTP/1.1 408"), "{out}");
    assert!(f.sent.lock().unwrap().is_empty());
}

#[test]
fn c10_a_normal_submission_still_goes_through_serve() {
    let (p, f) = start(
        Limits {
            per_ip_per_hour: 3,
            daily_cap: 100,
        },
        quick(),
    );
    assert_eq!(post(p, None, GOOD), 200);
    assert_eq!(f.sent.lock().unwrap().len(), 1);
}

// ---- through the site (its hosting proxy, then Cloud Run) the visitor is the rightmost entry outside Google's own ranges ----

#[test]
fn c11_through_the_site_a_client_that_writes_a_leading_entry_is_still_one_client() {
    let (p, f) = start(
        Limits {
            per_ip_per_hour: 3,
            daily_cap: 100,
        },
        Guard::default(),
    );
    // "<written by the client>, <visitor as the hosting proxy saw it>, <hosting proxy as Cloud Run saw it (a Google address)>"
    for i in 0..3 {
        assert_eq!(
            post(p, Some(&format!("9.9.9.{i}, 4.4.4.4, 66.249.84.229")), GOOD),
            200
        );
    }
    // a new leading value, or none, does not make a new client
    assert_eq!(
        post(p, Some("9.9.9.200, 4.4.4.4, 66.249.84.229"), GOOD),
        429
    );
    assert_eq!(post(p, Some("4.4.4.4, 66.249.84.229"), GOOD), 429);
    // another visitor behind the same hosting proxy address is another client
    assert_eq!(
        post(p, Some("9.9.9.201, 4.4.4.5, 66.249.84.229"), GOOD),
        200
    );
    assert_eq!(f.sent.lock().unwrap().len(), 4);
}

#[test]
fn c13_the_deploy_script_sets_no_proxy_count() {
    let s = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/deploy-contact.sh"
    ))
    .unwrap();
    assert!(!s.contains("CONTACT_TRUSTED_HOPS"), "{s}");
}

// ---- the client from Google's own address ranges, on both paths ----

#[test]
fn c14_the_measured_front_end_addresses_are_google_and_a_visitor_address_is_not() {
    for a in ["66.249.84.229", "74.125.209.4", "2001:4860::1"] {
        assert!(is_google_own(a.parse().unwrap()), "{a}");
    }
    for a in ["4.4.4.4", "9.9.9.1", "10.0.0.9", "2001:db8:1:2::1"] {
        assert!(!is_google_own(a.parse().unwrap()), "{a}");
    }
    // a mapped IPv4 address is judged as that IPv4 address
    assert!(is_google_own("::ffff:66.249.84.229".parse().unwrap()));
}

#[test]
fn c15_a_spoofed_leading_value_never_becomes_the_client_on_either_path() {
    let visitor = ("4.4.4.4".to_string(), KeyClass::Visitor);
    // direct to run.app: "<spoofed>, <visitor>"
    assert_eq!(client_key(Some("1.2.3.4, 4.4.4.4"), peer()), visitor);
    // through the site: "<spoofed>, <visitor>, <hosting proxy>"
    assert_eq!(
        client_key(Some("1.2.3.4, 4.4.4.4, 74.125.209.4"), peer()),
        visitor
    );
    // a spoofed Google address on the left changes nothing either
    assert_eq!(client_key(Some("66.249.84.229, 4.4.4.4"), peer()), visitor);
    assert_eq!(
        client_key(Some("66.249.84.229, 4.4.4.4, 74.125.209.4"), peer()),
        visitor
    );
}

#[test]
fn c16_several_google_entries_on_the_right_are_all_skipped() {
    assert_eq!(
        client_key(
            Some("9.9.9.9, 4.4.4.4, 66.249.84.229, 74.125.209.4"),
            peer()
        ),
        ("4.4.4.4".to_string(), KeyClass::Visitor)
    );
}

#[test]
fn c17_every_entry_google_is_the_shared_class_on_the_connection_address() {
    assert_eq!(
        client_key(Some("66.249.84.229, 74.125.209.4"), peer()),
        (PEER.to_string(), KeyClass::Shared)
    );
    assert_eq!(
        client_key(Some(""), peer()),
        (PEER.to_string(), KeyClass::Fallback)
    );
}

#[test]
fn c18_an_ipv6_visitor_behind_a_google_ipv6_hop_is_its_64() {
    let (k, c) = client_key(Some("2001:db8:1:2::1, 2001:4860:4860::8888"), peer());
    assert_eq!(c, KeyClass::Visitor);
    assert_eq!(k, client_key(Some("2001:db8:1:2:ffff::9"), peer()).0);
    assert!(k.ends_with("/64"), "{k}");
}

#[test]
fn c19_the_range_table_says_where_it_comes_from_when_and_how_to_refresh_it() {
    let t = GOOGLE_OWN_RANGES;
    assert!(
        t.contains("https://www.gstatic.com/ipranges/goog.json"),
        "source"
    );
    assert!(
        t.contains("https://www.gstatic.com/ipranges/cloud.json"),
        "customer ranges removed"
    );
    assert!(t.contains("2026-12-15"), "date");
    assert!(t.contains("syncToken 1797365673806"), "version");
    assert!(t.to_lowercase().contains("refresh"), "refresh note");
    let entries = t
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .count();
    assert_eq!(entries, 141);
}

#[test]
fn c20_the_request_log_line_names_the_class_and_never_an_address() {
    for (c, word) in [
        (KeyClass::Visitor, "visitor"),
        (KeyClass::Shared, "shared"),
        (KeyClass::Fallback, "fallback"),
    ] {
        let line = request_log_line(c);
        assert!(line.contains(word), "{line}");
        assert!(!line.chars().any(|ch| ch.is_ascii_digit()), "{line}");
        assert!(!line.contains('\n'), "{line}");
    }
}

#[test]
fn c15_an_unreadable_forwarded_for_line_is_never_dropped_to_promote_an_earlier_one() {
    let (p, f) = start(
        Limits {
            per_ip_per_hour: 3,
            daily_cap: 100,
        },
        Guard::default(),
    );
    // the client writes its own line, then a line with a non-ASCII byte onto which the front end appends the real address
    let xff = |i: usize| format!("9.9.9.{i}\r\nX-Forwarded-For: \u{e9}, 4.4.4.4");
    for i in 0..3 {
        assert_eq!(post(p, Some(&xff(i)), GOOD), 200);
    }
    assert_eq!(post(p, Some(&xff(200)), GOOD), 429);
    assert_eq!(f.sent.lock().unwrap().len(), 3);
}
