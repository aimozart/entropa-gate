//! Open connections are capped: once the cap is reached, a further connection is closed as soon as it is accepted, and a
//! slot frees when a connection ends. Loopback only, synthetic data.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_contact::{serve, Guard, Limits, Mailer, Message};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Nothing;
impl Mailer for Nothing {
    fn send(&self, _m: &Message) -> Result<(), String> {
        Ok(())
    }
}

fn start(max_connections: usize) -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let port = l.local_addr().unwrap().port();
    let guard = Guard {
        header_timeout: Duration::from_secs(30),
        max_connections,
        ..Guard::default()
    };
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::from_std(l).unwrap();
            let limits = Limits {
                per_ip_per_hour: 3,
                daily_cap: 100,
            };
            let _ = serve(l, Arc::new(Nothing), limits, guard).await;
        });
    });
    port
}

/// True when the server closes `s` within `within` without answering.
fn closed_within(s: &mut TcpStream, within: Duration) -> bool {
    s.set_read_timeout(Some(within)).unwrap();
    let mut buf = [0u8; 64];
    match s.read(&mut buf) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
    }
}

fn healthy(port: u16) -> bool {
    let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    if s.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out.starts_with("HTTP/1.1 200")
}

#[test]
fn cc1_a_connection_beyond_the_cap_is_closed_and_a_freed_slot_is_served() {
    let port = start(2);
    let t = Instant::now();
    while !healthy(port) {
        assert!(
            t.elapsed() < Duration::from_secs(10),
            "server did not start"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    // two idle connections hold both slots (they send nothing; the header timeout is long). A health check's connection may
    // still hold its slot for a moment, and then one of these is refused: the pair is taken again until both stay open
    let t = Instant::now();
    let (a, _b) = loop {
        let mut a = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut b = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let open = Duration::from_millis(300);
        if !closed_within(&mut a, open) && !closed_within(&mut b, open) {
            break (a, b);
        }
        if t.elapsed() > Duration::from_secs(10) {
            panic!("setup: two idle connections never both stayed open");
        }
        // the pair is let go and given time to free its slot before the next try
        drop((a, b));
        std::thread::sleep(Duration::from_millis(300));
    };
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    assert!(
        closed_within(&mut c, Duration::from_secs(2)),
        "a third connection was kept open past the cap"
    );
    drop(a);
    std::thread::sleep(Duration::from_millis(300));
    assert!(healthy(port), "a freed slot was not served");
}
