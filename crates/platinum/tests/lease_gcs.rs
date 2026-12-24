//! The writer lease over Cloud Storage's JSON API, tested ONLY against a loopback stand-in that speaks the three calls the
//! lease uses (read an object's bytes and generation, upload with ifGenerationMatch, delete with ifGenerationMatch). The
//! real endpoint is fixed; the loopback override takes only a loopback address and never sends a token.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_platinum::lease::{Clock, Lease, LeaseConfig, ObjectStore, StoreError};
use entropa_platinum::lease_gcs::GcsStore;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// What the stand-in keeps: objects with generations, and every request's header lines (lower-cased names).
#[derive(Default)]
struct State {
    objects: HashMap<String, (Vec<u8>, u64)>,
    next: u64,
    headers: Vec<Vec<String>>,
    paths: Vec<String>,
}

fn query(q: &str, k: &str) -> Option<String> {
    q.split('&')
        .find_map(|kv| kv.strip_prefix(&format!("{k}=")).map(decode))
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

/// Start the stand-in for bucket "lease-test"; returns its base URL and its state.
fn stand_in() -> (String, Arc<Mutex<State>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    let st = Arc::new(Mutex::new(State::default()));
    let s2 = st.clone();
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut c) = conn else { continue };
            let mut r = BufReader::new(c.try_clone().unwrap());
            let mut line = String::new();
            if r.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let mut parts = line.split_whitespace();
            let (method, target) = (
                parts.next().unwrap_or("").to_string(),
                parts.next().unwrap_or("").to_string(),
            );
            let mut headers = Vec::new();
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                let h = h.trim_end().to_string();
                if h.is_empty() {
                    break;
                }
                let lower = h.to_ascii_lowercase();
                if let Some(v) = lower.strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
                headers.push(lower);
            }
            let mut body = vec![0u8; len];
            r.read_exact(&mut body).unwrap();
            let (path, q) = target.split_once('?').unwrap_or((target.as_str(), ""));
            let mut s = s2.lock().unwrap();
            s.headers.push(headers);
            s.paths.push(target.clone());
            let read_prefix = "/storage/v1/b/lease-test/o/";
            let (status, extra, out): (&str, String, Vec<u8>) = match method.as_str() {
                "GET"
                    if path.starts_with(read_prefix)
                        && query(q, "alt").as_deref() == Some("media") =>
                {
                    let name = decode(&path[read_prefix.len()..]);
                    match s.objects.get(&name) {
                        Some((b, g)) => {
                            ("200 OK", format!("x-goog-generation: {g}\r\n"), b.clone())
                        }
                        None => ("404 Not Found", String::new(), b"{}".to_vec()),
                    }
                }
                "POST"
                    if path == "/upload/storage/v1/b/lease-test/o"
                        && query(q, "uploadType").as_deref() == Some("media") =>
                {
                    let name = query(q, "name").unwrap();
                    let want: u64 = query(q, "ifGenerationMatch").unwrap().parse().unwrap();
                    let now = s.objects.get(&name).map_or(0, |(_, g)| *g);
                    if now != want {
                        ("412 Precondition Failed", String::new(), b"{}".to_vec())
                    } else {
                        s.next += 1;
                        let g = s.next;
                        s.objects.insert(name.clone(), (body, g));
                        (
                            "200 OK",
                            String::new(),
                            format!(r#"{{"name":"{name}","generation":"{g}"}}"#).into_bytes(),
                        )
                    }
                }
                "DELETE" if path.starts_with(read_prefix) => {
                    let name = decode(&path[read_prefix.len()..]);
                    let want: u64 = query(q, "ifGenerationMatch").unwrap().parse().unwrap();
                    match s.objects.get(&name) {
                        Some((_, g)) if *g == want => {
                            s.objects.remove(&name);
                            ("204 No Content", String::new(), Vec::new())
                        }
                        Some(_) => ("412 Precondition Failed", String::new(), b"{}".to_vec()),
                        None => ("404 Not Found", String::new(), b"{}".to_vec()),
                    }
                }
                _ => ("400 Bad Request", String::new(), b"{}".to_vec()),
            };
            drop(s);
            let _ = write!(
                c,
                "HTTP/1.1 {status}\r\n{extra}content-length: {}\r\nconnection: close\r\n\r\n",
                out.len()
            );
            let _ = c.write_all(&out);
        }
    });
    (base, st)
}

const NAME: &str = "ledger/writer-lease";

#[test]
fn g1_the_real_endpoint_is_fixed_and_the_override_takes_only_loopback() {
    assert_eq!(
        GcsStore::new("lease-test").unwrap().base(),
        "https://storage.googleapis.com"
    );
    for bad in [
        "https://storage.googleapis.com",
        "http://10.0.0.1:80",
        "http://127.0.0.1.example.com:80",
        "http://example.com",
        "http://127.0.0.1",
        "ftp://127.0.0.1:21",
    ] {
        assert!(GcsStore::loopback(bad, "lease-test").is_err(), "{bad}");
    }
    assert!(GcsStore::loopback("http://127.0.0.1:9", "lease-test").is_ok());
    assert!(GcsStore::loopback("http://localhost:9", "lease-test").is_ok());
}

#[test]
fn g2_a_bucket_name_out_of_the_rules_is_refused() {
    for bad in ["", "ab", "Lease", "a/b", "a b", "a?b", &"x".repeat(64)] {
        assert!(GcsStore::new(bad).is_err(), "{bad:?}");
    }
    assert!(GcsStore::new("lease-test.1_a").is_ok());
}

#[test]
fn g3_reads_writes_and_deletes_follow_generations() {
    let (base, st) = stand_in();
    let s = GcsStore::loopback(&base, "lease-test").unwrap();
    assert_eq!(s.read(NAME).unwrap(), None);
    let g1 = s.write_if(NAME, b"one", 0).unwrap();
    assert_eq!(s.write_if(NAME, b"again", 0), Err(StoreError::Precondition));
    assert_eq!(s.read(NAME).unwrap(), Some((b"one".to_vec(), g1)));
    let g2 = s.write_if(NAME, b"two", g1).unwrap();
    assert_ne!(g1, g2);
    assert_eq!(
        s.write_if(NAME, b"stale", g1),
        Err(StoreError::Precondition)
    );
    assert_eq!(s.delete_if(NAME, g1), Err(StoreError::Precondition));
    s.delete_if(NAME, g2).unwrap();
    assert_eq!(s.read(NAME).unwrap(), None);
    // the object name travels encoded, so the "/" stays part of the name
    assert!(st
        .lock()
        .unwrap()
        .paths
        .iter()
        .any(|p| p.contains("ledger%2Fwriter-lease")));
}

#[test]
fn g4_the_loopback_store_never_sends_a_token_even_when_one_is_set() {
    std::env::set_var("GCP_ACCESS_TOKEN", "synthetic-token-must-not-travel");
    let (base, st) = stand_in();
    let s = GcsStore::loopback(&base, "lease-test").unwrap();
    let g = s.write_if(NAME, b"x", 0).unwrap();
    let _ = s.read(NAME).unwrap();
    s.delete_if(NAME, g).unwrap();
    let st = st.lock().unwrap();
    assert_eq!(st.headers.len(), 3);
    for h in &st.headers {
        assert!(!h.iter().any(|l| l.starts_with("authorization:")), "{h:?}");
        assert!(!h.iter().any(|l| l.contains("synthetic-token")), "{h:?}");
    }
}

#[test]
fn g5_a_store_that_is_down_is_an_error_never_a_lease() {
    // the port stays this test's own (each connection is accepted and dropped unanswered): a port released here could be
    // taken by a stand-in of another test process, which would answer this read and count it as one of its own requests
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for c in l.incoming() {
            drop(c);
        }
    });
    let s = GcsStore::loopback(&format!("http://127.0.0.1:{port}"), "lease-test").unwrap();
    assert!(matches!(s.read(NAME), Err(StoreError::Other(_))));
    assert!(matches!(
        s.write_if(NAME, b"x", 0),
        Err(StoreError::Other(_))
    ));
}

struct HandClock(AtomicU64);
impl Clock for HandClock {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[test]
fn g6_two_leases_over_the_store_never_both_hold() {
    let (base, _) = stand_in();
    let store: Arc<dyn ObjectStore> = Arc::new(GcsStore::loopback(&base, "lease-test").unwrap());
    let clock = Arc::new(HandClock(AtomicU64::new(1_000)));
    let cfg = LeaseConfig {
        ttl: 30,
        margin: 10,
    };
    let a = Lease::new(store.clone(), clock.clone(), NAME, "a", cfg);
    let b = Lease::new(store.clone(), clock.clone(), NAME, "b", cfg);
    assert!(a.try_acquire().unwrap());
    assert!(!b.try_acquire().unwrap());
    assert!(a.may_write() && !b.may_write());
    clock.0.store(1_031, Ordering::SeqCst);
    assert!(b.try_acquire().unwrap());
    assert!(
        !a.may_write(),
        "the old holder still writes after the lease moved"
    );
}
