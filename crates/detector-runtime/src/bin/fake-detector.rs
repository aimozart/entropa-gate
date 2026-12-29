//! A FAKE detector child for the supervisor's tests: no model. It reads request frames (4-byte big-endian length, then the bytes) from
//! stdin and acts on the request text: `answer:N` replies N; `junk` replies a non-number; `double` replies twice; `hang` never replies;
//! `slow:MS` sleeps MS then replies 1; `boom` aborts; `exit7` exits with code 7; `flood` writes an endless reply; `short` writes half a
//! reply and exits; `stream:PATH` answers 1 and then writes unasked replies
//! forever, adding a byte to PATH for every 1000; `mem:MB` touches MB megabytes and then hangs; `env` replies the number of environment variables it was given;
//! `twice` writes two replies at once; `stray` writes a reply and one more byte; `helper:PATH` starts a helper process that holds the
//! pipes, writes its process id to PATH and hangs (`helper-exit` exits instead, `helper-answer` answers 5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::io::{Read, Write};

fn reply(out: &mut impl Write, body: &[u8]) {
    let len = u32::try_from(body.len()).unwrap();
    out.write_all(&len.to_be_bytes()).unwrap();
    out.write_all(body).unwrap();
    out.flush().unwrap();
}

fn hang() -> ! {
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

fn main() {
    let mut input = std::io::stdin().lock();
    let mut out = std::io::stdout().lock();
    loop {
        let mut len = [0u8; 4];
        if input.read_exact(&mut len).is_err() {
            return;
        }
        let mut req = vec![0u8; u32::from_be_bytes(len) as usize];
        input.read_exact(&mut req).unwrap();
        let req = String::from_utf8_lossy(&req).into_owned();
        let (cmd, arg) = req.split_once(':').unwrap_or((req.as_str(), ""));
        match cmd {
            "answer" => reply(&mut out, arg.as_bytes()),
            "junk" => reply(&mut out, b"abc"),
            "double" => {
                reply(&mut out, b"1");
                reply(&mut out, b"2");
            }
            "hang" => hang(),
            "twice" => {
                // both frames in one write
                out.write_all(b"\x00\x00\x00\x015\x00\x00\x00\x016")
                    .unwrap();
                out.flush().unwrap();
            }
            "stray" => {
                // a whole reply and the first byte of another
                out.write_all(b"\x00\x00\x00\x015\x00").unwrap();
                out.flush().unwrap();
            }
            "helper" | "helper-exit" | "helper-answer" => {
                // the helper holds this process's own pipes; its process id goes to the named file
                // never waited for on purpose: stopping it is the supervisor's part
                #[allow(clippy::zombie_processes)]
                let helper = std::process::Command::new("/bin/sleep")
                    .arg("300")
                    .spawn()
                    .unwrap();
                std::fs::write(arg, helper.id().to_string()).unwrap();
                match cmd {
                    "helper" => hang(),
                    "helper-exit" => std::process::exit(0),
                    _ => reply(&mut out, b"5"),
                }
            }
            "slow" => {
                std::thread::sleep(std::time::Duration::from_millis(arg.parse().unwrap()));
                reply(&mut out, b"1");
            }
            "boom" => std::process::abort(),
            "exit7" => std::process::exit(7),
            "flood" => {
                out.write_all(&u32::MAX.to_be_bytes()).unwrap();
                loop {
                    if out.write_all(&[b'9'; 4096]).is_err() {
                        return;
                    }
                }
            }
            "stream" => {
                reply(&mut out, b"1");
                let mut log = std::fs::File::create(arg).unwrap();
                let mut n = 0u64;
                loop {
                    let len = 1u32.to_be_bytes();
                    if out
                        .write_all(&len)
                        .and_then(|()| out.write_all(b"1"))
                        .is_err()
                    {
                        return;
                    }
                    n += 1;
                    if n.is_multiple_of(1000) {
                        let _ = log.write_all(b".");
                    }
                }
            }
            "short" => {
                out.write_all(&5u32.to_be_bytes()).unwrap();
                out.write_all(b"12").unwrap();
                out.flush().unwrap();
                std::process::exit(0);
            }
            "mem" => {
                let mb: usize = arg.parse().unwrap();
                let mut v = vec![0u8; mb << 20];
                for i in (0..v.len()).step_by(4096) {
                    v[i] = 1;
                }
                std::hint::black_box(&v);
                hang()
            }
            // a coverage build's profile runtime sets __LLVM_PROFILE_RT_INIT_ONCE inside this process after it starts, so a child
            // given no environment still sees that one name; it is not counted (that exact name only: any other variable is)
            "env" => {
                let n = std::env::vars_os()
                    .filter(|(k, _)| k != "__LLVM_PROFILE_RT_INIT_ONCE")
                    .count();
                reply(&mut out, n.to_string().as_bytes())
            }
            _ => reply(&mut out, b"0"),
        }
    }
}
