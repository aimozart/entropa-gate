//! Tests only: a key service on the loopback address that gives prepared answers and keeps what it was asked.
#![allow(clippy::unwrap_used)]
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc::{channel, Receiver};

/// One request: its first line, its header lines in lower case, and its body.
#[derive(Debug)]
pub(crate) struct Asked {
    pub line: String,
    pub head: String,
    pub body: String,
}

/// Answer one connection after the other with (status, body); returns the address and what was asked.
pub(crate) fn serve(
    answers: Vec<(&'static str, &'static str, String)>,
) -> (String, Receiver<Asked>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = format!("http://{}", l.local_addr().unwrap());
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for (status, kind, body) in answers {
            let Ok((mut s, _)) = l.accept() else { return };
            let mut got = Vec::new();
            let (head, mut rest) = loop {
                let mut b = [0u8; 4096];
                let n = s.read(&mut b).unwrap_or(0);
                if n == 0 {
                    return;
                }
                got.extend_from_slice(&b[..n]);
                if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&got[..i]).into_owned();
                    break (head, got[i + 4..].to_vec());
                }
            };
            let (line, head) = head.split_once("\r\n").unwrap_or((&head, ""));
            let (line, head) = (line.to_string(), head.to_ascii_lowercase());
            let want: usize = head
                .lines()
                .find_map(|h| h.strip_prefix("content-length:"))
                .map_or(0, |v| v.trim().parse().unwrap());
            while rest.len() < want {
                let mut b = [0u8; 4096];
                let n = s.read(&mut b).unwrap_or(0);
                if n == 0 {
                    return;
                }
                rest.extend_from_slice(&b[..n]);
            }
            let body_in = String::from_utf8_lossy(&rest).into_owned();
            let _ = write!(
                s,
                "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tx.send(Asked {
                line,
                head,
                body: body_in,
            });
        }
    });
    (at, rx)
}
