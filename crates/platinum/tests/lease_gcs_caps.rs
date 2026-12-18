//! The Cloud Storage client reads no answer larger than an object may be: an object read over the cap is refused, and so is
//! an upload answer over it, whatever it says. Loopback stand-in only, no network.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_platinum::lease::{ObjectStore, StoreError};
use entropa_platinum::lease_gcs::GcsStore;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;

const NAME: &str = "ledger/writer-lease";

/// A stand-in that answers every request 200 with a generation and a body padded to `pad` bytes.
fn bloated(pad: usize) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut c) = conn else { continue };
            let mut r = BufReader::new(c.try_clone().unwrap());
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).unwrap_or(0) == 0 {
                    break;
                }
                let h = h.trim_end().to_ascii_lowercase();
                if h.is_empty() {
                    break;
                }
                if let Some(v) = h.strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; len];
            let _ = r.read_exact(&mut body);
            let answer = format!("{{\"generation\":\"7\",\"pad\":\"{}\"}}", "x".repeat(pad));
            let _ = write!(
                c,
                "HTTP/1.1 200 OK\r\nx-goog-generation: 7\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}",
                answer.len()
            );
        }
    });
    base
}

#[test]
fn gc1_an_answer_over_the_object_cap_is_refused_for_reads_and_uploads() {
    let s = GcsStore::loopback(&bloated(2 * 1024 * 1024), "lease-test").unwrap();
    assert!(matches!(s.read(NAME), Err(StoreError::Other(_))), "read");
    assert!(
        matches!(s.write_if(NAME, b"{}", 0), Err(StoreError::Other(_))),
        "upload"
    );
}

#[test]
fn gc2_a_small_answer_still_reads() {
    let s = GcsStore::loopback(&bloated(16), "lease-test").unwrap();
    assert_eq!(s.write_if(NAME, b"{}", 0), Ok(7));
    assert!(matches!(s.read(NAME), Ok(Some((_, 7)))));
}
