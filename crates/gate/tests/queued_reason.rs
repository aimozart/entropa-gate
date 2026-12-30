//! An event that has to wait in the outbox is answered with `queued` and exit code 3. Where waiting does not help and a person has to
//! look, the reason stands before it; a busy ledger passes by itself and gets the word alone. Test keys only; no network.
#![cfg_attr(unix, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
#[cfg(unix)]
use entropa_core::Probe;
#[cfg(unix)]
use entropa_gate::work::{configure, outbox_pending, set_revocations};
#[cfg(unix)]
use entropa_ledger::{FileStore, Handle};
#[cfg(unix)]
use entropa_tokens::{empty_revocations, issue_a, Claims, Tier};
#[cfg(unix)]
use std::path::Path;

/// A node in `top` that may record work, and its token file beside it.
#[cfg(unix)]
fn work_node(top: &Path) {
    let dir = top.join("node");
    entropa_gate::keys::init(&dir).unwrap();
    let issuer = Probe::spawn();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let subjects = [("bob", Handle::BuilderAgent)];
    configure(&dir, &issuer.pubkey_hex(), "synthetic-audience", &subjects).unwrap();
    set_revocations(&dir, &empty_revocations(&issuer, now)).unwrap();
    let claims = Claims {
        token_id: format!("{:032x}", 2),
        subject: "bob".into(),
        tier: Tier::T1,
        corpora: vec![],
        actions: vec!["record:finding".into()],
        spend_cap: 0,
        rate_cap: 120,
        not_before: now - 60,
        expiry: now + 86_400,
        audience: "synthetic-audience".into(),
        parent: None,
    };
    std::fs::write(top.join("token"), issue_a(&issuer, &claims).unwrap()).unwrap();
}

/// Exit code, stdout and stderr of `work record` of finding `i`, or of `work replay` when there is none.
#[cfg(unix)]
fn work(top: &Path, i: Option<usize>) -> (i32, String, String) {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut c = Command::new(env!("CARGO_BIN_EXE_entropa-gate"));
    c.arg("work")
        .arg(if i.is_some() { "record" } else { "replay" });
    c.arg("--dir").arg(top.join("node"));
    if i.is_some() {
        c.arg("--token").arg(top.join("token"));
    }
    let mut c = c
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let event = i.map_or(String::new(), |i| {
        format!(r#"{{"event":"finding","finding_id":"f-{i}","severity":"low"}}"#)
    });
    let mut to = c.stdin.take().unwrap();
    let _ = to.write_all(event.as_bytes());
    drop(to);
    let o = c.wait_with_output().unwrap();
    let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
    (o.status.code().unwrap(), text(&o.stdout), text(&o.stderr))
}

/// Queued as before (exit code 3, nothing on stdout, `queued` a line of its own at the end), with `why` before it.
#[cfg(unix)]
fn waits(what: &str, r: (i32, String, String), why: &str) {
    assert_eq!((r.0, r.1.as_str()), (3, ""), "{what}: {r:?}");
    let lines: Vec<&str> = r.2.lines().collect();
    assert_eq!(lines.last(), Some(&"queued"), "{what}: {}", r.2);
    let told = lines.iter().filter(|l| l.contains(why)).count();
    assert_eq!((told, lines.len()), (1, 2), "{what}: {}", r.2);
}

// Unix only: makes a node key, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn qr1_an_event_that_waits_for_a_person_says_why() {
    let t = tempfile::tempdir().unwrap();
    let top = t.path();
    work_node(top);
    let (code, out, err) = work(top, Some(0));
    assert_eq!((code, err.as_str()), (0, ""), "control: {out}");
    let dir = top.join("node");
    {
        let _other = FileStore::open(&dir.join("work")).unwrap();
        // it passes by itself: the word alone, as before
        for i in [Some(1), Some(2), None] {
            assert_eq!(work(top, i), (3, String::new(), "queued\n".into()), "{i:?}");
        }
    }
    assert_eq!(outbox_pending(&dir), 2);
    let cps = dir.join("work/checkpoints.log");
    let sound = std::fs::read(&cps).unwrap();
    std::fs::write(&cps, "zz\n").unwrap();
    waits("damaged", work(top, Some(3)), "checkpoints.log");
    waits("damaged replay", work(top, None), "checkpoints.log");
    std::fs::write(&cps, &sound).unwrap();
    // two records without a checkpoint: a person has to look, and a new event waits behind the older ones
    let rec = dir.join("work/records.log");
    let records = std::fs::read_to_string(&rec).unwrap();
    std::fs::write(&rec, records.repeat(3)).unwrap();
    waits(
        "behind older ones",
        work(top, Some(4)),
        "docs/RUNBOOK-FAILURES.md",
    );
    std::fs::write(&rec, &records).unwrap();
    assert_eq!(outbox_pending(&dir), 4);
    let (code, _, err) = work(top, None);
    assert_eq!((code, err.as_str()), (0, ""), "all are taken in the end");
    assert_eq!(outbox_pending(&dir), 0);
}
