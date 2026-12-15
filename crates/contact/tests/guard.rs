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

fn guard(hops: usize) -> Guard {
    Guard {
        trusted_hops: hops,
        ..Guard::default()
    }
}

// ---- F1: the client is the address the trusted proxy saw, never a value the client wrote ----

#[test]
fn c1_the_client_key_is_the_entry_the_trusted_proxy_appended() {
    // the proxy appends the address it saw; everything to its left was written by the client
    assert_eq!(client_key(Some("6.6.6.6, 4.4.4.4"), 1, peer()), "4.4.4.4");
    assert_eq!(client_key(Some("6.6.6.6,4.4.4.4"), 1, peer()), "4.4.4.4");
    assert_eq!(client_key(Some("4.4.4.4, 35.0.0.1"), 2, peer()), "4.4.4.4");
    // no proxy trusted: the header is ignored
    assert_eq!(client_key(Some("6.6.6.6, 4.4.4.4"), 0, peer()), PEER);
    assert_eq!(client_key(None, 1, peer()), PEER);
    // fewer entries than trusted hops, or an entry that is not an address: the connection's own address
    assert_eq!(client_key(Some("4.4.4.4"), 2, peer()), PEER);
    assert_eq!(client_key(Some("6.6.6.6, not-an-ip"), 1, peer()), PEER);
    // one IPv6 /64 is one client (a host can take any address in its /64); a mapped IPv4 address is that IPv4 address
    assert_eq!(
        client_key(Some("2001:db8:1:2::1"), 1, peer()),
        client_key(Some("2001:db8:1:2:ffff::9"), 1, peer())
    );
    assert_ne!(
        client_key(Some("2001:db8:1:2::1"), 1, peer()),
        client_key(Some("2001:db8:1:3::1"), 1, peer())
    );
    assert_eq!(client_key(Some("::ffff:4.4.4.4"), 1, peer()), "4.4.4.4");
}

#[test]
fn c2_a_client_that_rewrites_the_leftmost_forwarded_entry_is_still_one_client() {
    let (p, f) = start(
        Limits {
            per_ip_per_hour: 3,
            daily_cap: 100,
        },
        guard(1),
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
fn c4_the_binary_refuses_to_start_without_a_trusted_hop_count() {
    for value in [None, Some(""), Some("one"), Some("-1")] {
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-contact"));
        cmd.env_clear()
            .env("GMAIL_SA_KEY", "{}")
            .env("GMAIL_SENDER", "sender@example.com")
            .env("CONTACT_TO", "inbox@example.com")
            .env("BIND", "127.0.0.1")
            .env("PORT", "1");
        if let Some(v) = value {
            cmd.env("CONTACT_TRUSTED_HOPS", v);
        }
        let out = cmd.output().unwrap();
        assert!(!out.status.success(), "{value:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("CONTACT_TRUSTED_HOPS"),
            "{value:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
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
        trusted_hops: 0,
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

// ---- behind two proxies (the site's hosting proxy, then Cloud Run): the visitor is the second entry from the right ----

#[test]
fn c11_behind_two_proxies_a_client_that_writes_a_leading_entry_is_still_one_client() {
    let (p, f) = start(
        Limits {
            per_ip_per_hour: 3,
            daily_cap: 100,
        },
        guard(2),
    );
    // "<written by the client>, <visitor as the hosting proxy saw it>, <hosting proxy as Cloud Run saw it>"
    for i in 0..3 {
        assert_eq!(
            post(p, Some(&format!("9.9.9.{i}, 4.4.4.4, 35.191.0.1")), GOOD),
            200
        );
    }
    // a new leading value, or none, does not make a new client
    assert_eq!(post(p, Some("9.9.9.200, 4.4.4.4, 35.191.0.1"), GOOD), 429);
    assert_eq!(post(p, Some("4.4.4.4, 35.191.0.1"), GOOD), 429);
    // another visitor behind the same hosting proxy address is another client
    assert_eq!(post(p, Some("9.9.9.201, 4.4.4.5, 35.191.0.1"), GOOD), 200);
    assert_eq!(f.sent.lock().unwrap().len(), 4);
}

#[test]
fn c12_the_binary_refuses_to_start_with_no_trusted_proxy() {
    // the service always runs behind at least Cloud Run's own proxy, so 0 would make that proxy every client
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-contact"))
        .env_clear()
        .env("GMAIL_SA_KEY", "{}")
        .env("GMAIL_SENDER", "sender@example.com")
        .env("CONTACT_TO", "inbox@example.com")
        .env("BIND", "127.0.0.1")
        .env("PORT", "1")
        .env("CONTACT_TRUSTED_HOPS", "0")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("CONTACT_TRUSTED_HOPS"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn c13_the_deploy_script_trusts_two_proxies() {
    let s = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/deploy-contact.sh"
    ))
    .unwrap();
    assert!(s.contains("CONTACT_TRUSTED_HOPS=2,"), "{s}");
    assert!(!s.contains("CONTACT_TRUSTED_HOPS=1"), "{s}");
}
