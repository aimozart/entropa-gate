#![no_main]
//! Two halves, chosen by the first byte. (1) The visitor key: any X-Forwarded-For text and hop count gives either the peer address or
//! an address that is really one of the header's entries (IPv6 cut to its /64), and with no trusted hop always the peer. (2) The real
//! server, started once in this process on a loopback port: any bytes sent as a request are answered with an HTTP/1.1 status line (an
//! HTTP/1.0 status line to a request that says HTTP/1.0, as HTTP allows) or a closed connection, never a server error other than "busy",
//! and the server still answers its health check afterwards.
use entropa_try_http::client_key;
use entropa_try_http::settings::Settings;
use libfuzzer_sys::fuzz_target;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::OnceLock;
use std::time::Duration;

const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));

fn addr() -> SocketAddr {
    static A: OnceLock<SocketAddr> = OnceLock::new();
    *A.get_or_init(|| {
        // the port may be taken (by another worker, or by an outgoing connection): try the next one until this process's own
        // server is the one that answers. The ports are below the range the system gives to outgoing connections.
        for k in 0..50 {
            let port = 10_000 + (std::process::id() + k * 997) % 22_000;
            let a: SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
            if std::net::TcpListener::bind(a).is_err() {
                continue;
            }
            let s = Settings {
                listen: a,
                trusted_hops: 1,
                allow_origin: "https://try.example.test".into(),
                global_per_min: u32::MAX,
                daily: u32::MAX,
                concurrency: 64,
                stats_secs: 3_600,
            };
            let server = std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("runtime");
                let _ = rt.block_on(entropa_try_http::server::run(s));
            });
            for _ in 0..200 {
                if server.is_finished() {
                    break;
                }
                if health(a) {
                    // a server that could not listen has ended by now: the answer was then somebody else's
                    std::thread::sleep(Duration::from_millis(50));
                    if server.is_finished() {
                        break;
                    }
                    return a;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
        panic!("the server did not start");
    })
}

// The connection is not half-closed: the server reads a half-close as the client leaving and answers nothing. A request that is not
// complete is left to the server's own header and body timeouts; the reply is read for at most `wait`.
fn exchange(a: SocketAddr, req: &[u8], wait: Duration) -> Vec<u8> {
    let Ok(mut s) = TcpStream::connect_timeout(&a, Duration::from_secs(2)) else { return Vec::new() };
    let _ = s.set_read_timeout(Some(wait));
    let _ = s.write_all(req);
    let mut out = Vec::new();
    let _ = s.take(1 << 16).read_to_end(&mut out);
    out
}

fn health(a: SocketAddr) -> bool {
    exchange(a, b"GET /healthz HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", Duration::from_secs(5)).starts_with(b"HTTP/1.1 200")
}

fn render(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v) => v.to_string(),
        IpAddr::V6(v) => match v.to_ipv4_mapped() {
            Some(m) => m.to_string(),
            None => {
                let s = v.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        },
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else { return };
    if mode & 1 == 0 {
        let xff = String::from_utf8_lossy(rest);
        let hops = usize::from(mode >> 1) % 5;
        let key = client_key(Some(&xff), hops, PEER);
        if hops == 0 {
            assert_eq!(key, render(PEER));
        }
        let from_header = xff.split(',').map(str::trim).filter_map(|e| e.parse::<IpAddr>().ok()).any(|ip| render(ip) == key);
        assert!(key == render(PEER) || from_header, "key {key:?} is neither the peer nor an entry of the header");
        return;
    }
    let a = addr();
    let reply = exchange(a, &rest[..rest.len().min(8_192)], Duration::from_millis(300));
    if !reply.is_empty() {
        let shown = String::from_utf8_lossy(&reply[..reply.len().min(40)]);
        // a reply to a request line that says HTTP/1.0 is an HTTP/1.0 reply (the server answers in the version asked for)
        let status = reply.strip_prefix(b"HTTP/1.1 ").or_else(|| reply.strip_prefix(b"HTTP/1.0 "));
        let Some(status) = status else { panic!("not an HTTP/1.x reply: {shown:?}") };
        assert!(!status.starts_with(b"5") || status.starts_with(b"503"), "server error: {shown:?}");
    }
    if mode & 0x3f == 1 {
        assert!(health(a), "the server stopped answering");
    }
});
