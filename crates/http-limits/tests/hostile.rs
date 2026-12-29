//! The same hostile clients against each service that uses the shared limits, over loopback: 100 that send headers and
//! never finish, 20 that trickle a body and 70 that pipeline requests and read nothing. All data is synthetic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use axum::Router;
use entropa_core::Probe;
use entropa_http_limits::{serve, Limits};
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// Short times, so the test is quick; `max_connections` is what the service uses by default.
fn short(max_connections: usize) -> Limits {
    Limits {
        header: Duration::from_secs(2),
        body: Duration::from_secs(3),
        write_idle: Duration::from_secs(2),
        connection_max: Duration::from_secs(7),
        max_connections,
        max_body: 64 * 1024,
    }
}

/// Run `server` on its own runtime with a listener on a free loopback port.
fn start<F, Fut>(server: F) -> u16
where
    F: FnOnce(tokio::net::TcpListener) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let _ = server(tokio::net::TcpListener::from_std(l).unwrap()).await;
        });
    });
    port
}

fn connect(port: u16) -> TcpStream {
    let c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.set_write_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    c
}

/// Whether the server has closed `c` by `end`, and how many responses it sent first.
fn closed_by(c: &mut TcpStream, end: Instant) -> (bool, usize) {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let count = |out: &[u8]| String::from_utf8_lossy(out).matches("HTTP/1.1 ").count();
    loop {
        let left = end
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(200));
        c.set_read_timeout(Some(left)).unwrap();
        match c.read(&mut buf) {
            Ok(0) => return (true, count(&out)),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return (false, count(&out))
            }
            Err(_) => return (true, count(&out)),
        }
        if Instant::now() > end {
            return (false, count(&out));
        }
    }
}

fn attack(port: u16, health: &str, post: &str) {
    let slow_headers: Vec<TcpStream> = (0..100)
        .map(|_| {
            let mut c = connect(port);
            let _ = c.write_all(format!("GET {health} HTTP/1.1\r\nHost: x\r\n").as_bytes());
            c
        })
        .collect();
    let slow_bodies: Vec<TcpStream> = (0..20)
        .map(|_| {
            let mut c = connect(port);
            let _ = c.write_all(format!("POST {post} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{{").as_bytes());
            c
        })
        .collect();
    let mut trickle: Vec<TcpStream> = slow_bodies.iter().map(|c| c.try_clone().unwrap()).collect();
    std::thread::spawn(move || {
        for _ in 0..300 {
            std::thread::sleep(Duration::from_millis(100));
            for c in &mut trickle {
                let _ = c.write_all(b" ");
            }
        }
    });
    let ask = format!("GET {health} HTTP/1.1\r\nHost: x\r\n\r\n").repeat(3000);
    let never_read: Vec<TcpStream> = (0..70)
        .map(|_| {
            let mut c = connect(port);
            let _ = c.write_all(ask.as_bytes());
            c
        })
        .collect();

    let mut probe = connect(port);
    probe
        .write_all(
            format!("GET {health} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .unwrap();
    let (closed, answers) = closed_by(&mut probe, Instant::now() + Duration::from_secs(30));
    assert!(
        closed && answers == 1,
        "the probe behind the flood was not answered in 30 s"
    );

    let end = Instant::now() + Duration::from_secs(20);
    for (kind, group) in [
        ("slow header", slow_headers),
        ("trickled body", slow_bodies),
        ("never reading", never_read),
    ] {
        let mut held = 0;
        let mut reused = 0;
        for mut c in group {
            let (closed, answers) = closed_by(&mut c, end);
            held += usize::from(!closed);
            reused += usize::from(answers > 1);
        }
        assert_eq!(
            (held, reused),
            (0, 0),
            "{kind}: (connections still open, connections that served more than one request)"
        );
    }
}

fn run(router: Router, max_connections: usize, health: &str, post: &str) {
    let port = start(move |l| serve(l, router, short(max_connections)));
    attack(port, health, post);
}

#[test]
fn h1_the_ingest_service_frees_itself() {
    use entropa_api::ingest::{router, IngestState};
    use entropa_api::partner_directory::CachedPartnerDirectory;
    use entropa_api::pubsub::PubSubPublisher;
    let topic = "synthetic-topic".to_string();
    let state = IngestState::new(PubSubPublisher { topic }, CachedPartnerDirectory::default());
    run(router(state), 128, "/api/tx", "/api/tx");
}

#[test]
fn h2_the_transparency_service_frees_itself() {
    use entropa_api::transparency_proto::{router, ProtoState};
    run(router(ProtoState::new()), 128, "/api/health", "/api/tx");
}

#[test]
fn h3_the_witness_service_frees_itself() {
    use entropa_witnessd::{app, serve, FileStateStore, ServeLimits, WitnessConfig};
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("hostile-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log_key = Probe::from_signing_key_hex(&"5c".repeat(32)).unwrap();
    let cfg = WitnessConfig {
        logs: vec![(log_key.pubkey_hex(), true)],
    };
    let witness_key = Probe::from_signing_key_hex(&"9a".repeat(32)).unwrap();
    let router = app(
        cfg,
        FileStateStore::open(&dir).unwrap(),
        Box::new(witness_key),
    )
    .unwrap();
    let limits = ServeLimits {
        header: Duration::from_secs(2),
        body: Duration::from_secs(3),
        max_connections: 64,
    };
    let port = start(move |l| serve(l, router, limits));
    attack(port, "/healthz", "/v1/cosign");
}
