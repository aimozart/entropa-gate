#![no_main]
//! The witness service's real server (its own accept loop and limits), started once in this process on a loopback port with a file
//! state in a temporary directory and one known log. The first byte chooses the shape: odd sends the rest as raw request bytes;
//! even sends it as the body of a well-formed `POST /v1/cosign` (and, when bit 1 is set, first a cosign request for the known log
//! with a real consistency proof from the stored size, so the stored state grows up to 16 records). Invariants: any reply is an HTTP/1.x status line (HTTP/1.0 or HTTP/1.1 and a space) or nothing; never a
//! server error other than 503; the witness's stored state always reads back (its strict reader) and never moves backwards; and
//! the server still answers its health check.
use entropa_core::merkle::{consistency_proof, leaf_hash};
use entropa_core::transparency_log::TransparencyLog;
use entropa_core::Probe;
use entropa_witness::{log_id_for, StateStore};
use entropa_witnessd::{app, serve, FileStateStore, ServeLimits, WitnessConfig};
use libfuzzer_sys::fuzz_target;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

struct World {
    addr: SocketAddr,
    dir: PathBuf,
    log: Probe,
}

fn world() -> &'static World {
    static W: OnceLock<World> = OnceLock::new();
    W.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("witnessd-fuzz-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("state dir");
        let log = Probe::from_signing_key_hex(&"3c".repeat(32)).expect("log key");
        let cfg = WitnessConfig { logs: vec![(log.pubkey_hex(), true)] };
        let store = FileStateStore::open(&dir).expect("store");
        let key = Probe::from_signing_key_hex(&"9a".repeat(32)).expect("witness key");
        let router = app(cfg, store, Box::new(key)).expect("app");
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        l.set_nonblocking(true).expect("nonblocking");
        let addr = l.local_addr().expect("addr");
        let limits = ServeLimits { header: Duration::from_secs(2), body: Duration::from_secs(2), max_connections: 64 };
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("runtime");
            rt.block_on(async move {
                let _ = serve(tokio::net::TcpListener::from_std(l).expect("listener"), router, limits).await;
            });
        });
        for _ in 0..200 {
            if health(addr) {
                return World { addr, dir, log };
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("the witness did not start");
    })
}

// The connection is not half-closed (a half-close reads as the client leaving); the reply is read for at most `wait`.
fn exchange(a: SocketAddr, req: &[u8], wait: Duration) -> Vec<u8> {
    let Ok(mut c) = TcpStream::connect_timeout(&a, Duration::from_secs(2)) else { return Vec::new() };
    let _ = c.set_read_timeout(Some(wait));
    let _ = c.write_all(req);
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    out
}

fn health(a: SocketAddr) -> bool {
    exchange(a, b"GET /healthz HTTP/1.1\r\nHost: w\r\nConnection: close\r\n\r\n", Duration::from_secs(5)).starts_with(b"HTTP/1.1 200")
}

fn post(body: &[u8]) -> Vec<u8> {
    let mut r = format!("POST /v1/cosign HTTP/1.1\r\nHost: w\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    r.extend_from_slice(body);
    r
}

/// A cosign request the witness accepts for the known log: a checkpoint over `n` records with a real consistency proof from the
/// stored size `old` (none for a first checkpoint or the same size), so the stored state grows; a smaller `n` is a rollback the
/// witness refuses.
fn good(log: &Probe, n: usize, old: usize) -> Vec<u8> {
    let mut l = TransparencyLog::new();
    for i in 0..n {
        l.append(format!("fuzz-{i}").as_bytes());
    }
    let leaves: Vec<_> = (0..n).map(|i| leaf_hash(format!("fuzz-{i}").as_bytes())).collect();
    let proof: Vec<String> = if old == 0 || old >= n {
        Vec::new()
    } else {
        consistency_proof(&leaves, old).map(|p| p.iter().map(hex::encode).collect()).unwrap_or_default()
    };
    let cp = l.checkpoint(log, 1_699_999_000 + n as u64);
    serde_json::json!({"v":1,"log_id":log_id_for(&log.pubkey_hex()),"checkpoint":{"root":hex::encode(cp.root),"size":cp.size,"timestamp":cp.timestamp,"proposer_pubkey":cp.proposer_pubkey,"signature":cp.signature},"consistency":proof})
        .to_string()
        .into_bytes()
}

/// The stored size for the known log, read by the witness's own strict reader (a new store on the same directory).
fn stored_size(w: &World) -> usize {
    let s = FileStateStore::open(&w.dir).expect("the witness state no longer reads back");
    let got = StateStore::get(&s, &log_id_for(&w.log.pubkey_hex())).expect("the witness state no longer reads back");
    got.map_or(0, |(st, _)| st.size)
}

fn check_reply(reply: &[u8]) {
    if reply.is_empty() {
        return;
    }
    let shown = String::from_utf8_lossy(&reply[..reply.len().min(40)]);
    let status = reply.strip_prefix(b"HTTP/1.1 ").or_else(|| reply.strip_prefix(b"HTTP/1.0 "));
    let Some(status) = status else { panic!("not an HTTP/1.x reply: {shown:?}") };
    assert!(!status.starts_with(b"5") || status.starts_with(b"503"), "server error: {shown:?}");
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else { return };
    let w = world();
    let before = stored_size(w);
    let rest = &rest[..rest.len().min(16_384)];
    if mode & 1 == 1 {
        check_reply(&exchange(w.addr, rest, Duration::from_millis(300)));
    } else {
        if mode & 2 == 2 {
            check_reply(&exchange(w.addr, &post(&good(&w.log, 1 + usize::from(mode >> 4), before)), Duration::from_secs(2)));
        }
        check_reply(&exchange(w.addr, &post(rest), Duration::from_secs(2)));
    }
    assert!(stored_size(w) >= before, "the witness state moved backwards");
    if mode & 0x3f == 1 {
        assert!(health(w.addr), "the witness stopped answering");
    }
});
