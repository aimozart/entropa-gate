//! Two readers that share no code must say the same of every ledger: the gate's own `verify` and `work verify`, and `read_ledger.py`,
//! which is written from the specifications in plain Python. The ledgers are signed as they stand, so a signature never hides a difference in
//! the forms or the rules. Synthetic data, test keys.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "../../ledger/tests/common/v2.rs"]
mod v2;
use entropa_core::anchor::sign_v2;
use entropa_core::merkle;
use entropa_core::transparency_log::{
    decode_record, encode_record, sign_checkpoint, TransparencyLog,
};
use entropa_core::Probe;
use entropa_ledger::{Handle, Kind, LabelCode, Provider, ReasonCode, Tenant, WordList};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const A: Option<&str> = Some("acme");

const SEED: &str = "2f";
fn key() -> Probe {
    Probe::from_signing_key_hex(&SEED.repeat(32)).unwrap()
}
/// The folder of a ledger in its node.
fn folder(ledger: &str) -> &'static str {
    if ledger == "work" {
        "work"
    } else {
        "ledger"
    }
}
/// The key file of a node, for its owner alone.
#[cfg(unix)]
fn write_key(node: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let file = node.join("platinum.key");
    std::fs::write(&file, SEED.repeat(32)).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
}
#[cfg(not(unix))]
fn write_key(_node: &Path) {}
/// The public or the private half of `k`, where the gate looks for it.
fn make_node(node: &Path, ledger: &str, k: &Probe) {
    if ledger == "work" {
        std::fs::write(node.join("node.pub"), k.pubkey_hex()).unwrap();
    } else {
        write_key(node);
    }
}
/// What the gate says of a ledger of its node, without the root it adds for a work ledger.
fn gate_says(node: &Path, ledger: &str) -> String {
    let said = if ledger == "work" {
        entropa_gate::work::verify_work(node).map_err(|e| e.to_string())
    } else if cfg!(unix) {
        entropa_gate::node::verify(node).map_err(|e| e.to_string())
    } else {
        // no key file is read there, and the gate asks the node core this
        let decisions = |k| k == Kind::PlatinumDecision;
        entropa_nodecore::verify_ledger(node, "ledger", decisions, &key().pubkey_hex())
            .map_err(|e| e.to_string())
    };
    match said {
        Ok(line) => line.split(" root=").next().unwrap().to_string(),
        Err(e) => format!("REFUSED {e}"),
    }
}

/// One ledger: what it is, which kind it is read as, and its two files.
struct Case {
    what: String,
    ledger: &'static str,
    records: String,
    checkpoints: String,
}
fn hex_lines(records: &[Vec<u8>]) -> String {
    records
        .iter()
        .map(|r| format!("{}\n", hex::encode(r)))
        .collect()
}
fn under_one(k: &Probe, records: &[Vec<u8>]) -> String {
    let mut log = TransparencyLog::new();
    for r in records {
        log.append(r);
    }
    format!(
        "{}\n",
        serde_json::to_string(&log.checkpoint(k, v2::TS)).unwrap()
    )
}
fn case(k: &Probe, what: impl Into<String>, ledger: &'static str, records: &[Vec<u8>]) -> Case {
    Case {
        what: what.into(),
        ledger,
        records: hex_lines(records),
        checkpoints: under_one(k, records),
    }
}

/// What the two readers say of each case: (the gate, the Python reader).
fn both(tag: &str, cases: &[Case]) -> Vec<(String, String)> {
    let k = key();
    let of_this_run = &Probe::spawn().pubkey_hex()[..16];
    let top =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("two-readers-{tag}-{of_this_run}"));
    let dirs: Vec<PathBuf> = (0..cases.len()).map(|i| top.join(i.to_string())).collect();
    for (d, c) in dirs.iter().zip(cases) {
        let l = d.join(folder(c.ledger));
        std::fs::create_dir_all(&l).unwrap();
        std::fs::write(l.join("records.log"), &c.records).unwrap();
        std::fs::write(l.join("checkpoints.log"), &c.checkpoints).unwrap();
        make_node(d, c.ledger, &k);
    }
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/ledger_reader/read_ledger.py");
    let name = python().expect("Python 3 is needed for this test");
    let workers = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 8));
    let size = cases.len().div_ceil(workers).max(1);
    let out = std::thread::scope(|s| {
        let parts: Vec<_> = dirs
            .chunks(size)
            .zip(cases.chunks(size))
            .map(|(dirs, cases)| {
                let (script, key) = (&script, k.pubkey_hex());
                s.spawn(move || {
                    let mut python = Command::new(name)
                        .args(["-B", script.to_str().unwrap(), "--many"])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .spawn()
                        .expect("Python 3 starts");
                    let mut ask = python.stdin.take().unwrap();
                    let mut lines = BufReader::new(python.stdout.take().unwrap()).lines();
                    let out: Vec<(String, String)> = dirs
                        .iter()
                        .zip(cases)
                        .map(|(d, c)| {
                            let l = d.join(folder(c.ledger));
                            writeln!(ask, "{}\t{}\t{key}", l.display(), c.ledger).unwrap();
                            let theirs = lines.next().expect(&c.what).unwrap();
                            let ours = gate_says(d, c.ledger);
                            (ours, theirs)
                        })
                        .collect();
                    drop(ask);
                    assert!(python.wait().unwrap().success());
                    out
                })
            })
            .collect();
        parts.into_iter().flat_map(|p| p.join().unwrap()).collect()
    });
    std::fs::remove_dir_all(&top).unwrap();
    out
}
/// The name Python 3 has here, `python3` or `python`. A program that starts under that name is not enough: it must end well and say that
/// it is Python 3 (Windows has a stand-in that does neither).
fn python() -> Option<&'static str> {
    ["python3", "python"].into_iter().find(|name| {
        Command::new(name)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success() && o.stdout.starts_with(b"Python 3"))
    })
}
/// Whether Python is here. Where it is not, the test says so and is passed over; with ENTROPA_REQUIRE_TOOLS=1, which the CI sets, that is
/// a failure.
fn python_or_skip(test: &str) -> bool {
    if python().is_some() {
        return true;
    }
    assert!(
        std::env::var("ENTROPA_REQUIRE_TOOLS").as_deref() != Ok("1"),
        "{test}: python3 is required (ENTROPA_REQUIRE_TOOLS=1) but was not found"
    );
    eprintln!("SKIPPED {test}: python3 is not installed here, so this check was not run");
    false
}

/// Both say the same of every case; how many are sound and how many are not.
fn agree(tag: &str, cases: &[Case]) -> (usize, usize) {
    let mut sound = 0;
    let mut differ = Vec::new();
    for (c, (ours, theirs)) in cases.iter().zip(both(tag, cases)) {
        let same = if ours.starts_with("OK ") {
            sound += 1;
            ours == theirs
        } else {
            theirs.starts_with("REFUSED ")
        };
        if !same {
            differ.push(format!("{}: {ours} / {theirs}", c.what));
        }
    }
    assert!(
        differ.is_empty(),
        "{} of {} differ:\n{}",
        differ.len(),
        cases.len(),
        differ.join("\n")
    );
    (sound, cases.len() - sound)
}

/// The text of an event of either version, signed as it stands; a work block has its own subject hash unless `subject` is false.
fn signed(k: &Probe, mut e: Value, subject: bool) -> String {
    if subject && e["work"].is_object() {
        let mut h = blake3::Hasher::new();
        h.update(b"entropa-work-subject-v1\0");
        h.update(v2::text(&e["work"]).as_bytes());
        e["subject_hash"] = json!(h.finalize().to_hex().as_str());
    }
    if e["type"] == "entropa.event" || e["v"] == 2 {
        return v2::signed(k, e);
    }
    let digest = entropa_ledger::event_digest(v2::text(&e).as_bytes());
    e["sig"] = json!(k.sign_hex(&digest));
    v2::text(&e)
}
/// The event in a record, without its signature.
fn event_of(record: &[u8]) -> Value {
    let (payload, _) = decode_record(record).unwrap();
    let mut e: Value = serde_json::from_str(&payload).unwrap();
    e.as_object_mut().unwrap().remove("sig").unwrap();
    e
}

/// The names, an own word, one decision or work record that uses it.
fn decisions(k: &Probe) -> Vec<Value> {
    vec![
        v2::names(k, "decisions", A, false),
        v2::word(k, "label", "x-a", Some("An own word")),
        v2::decision(k, 1, A, false, "x-a"),
    ]
}
fn works(k: &Probe) -> Vec<Value> {
    vec![
        v2::names(k, "work", A, false),
        v2::word(k, "actor", "x-a", None),
        v2::work(k, 1, A, false, "x-a"),
    ]
}

// Runs off Unix: no key file is made or read there, and the node core is asked in the place of the gate
#[test]
fn ir1_every_value_in_every_field_is_judged_the_same() {
    if !python_or_skip("ir1") {
        return;
    }
    let k = key();
    let digits = |n: usize| "a".repeat(n);
    let mut values = vec![
        json!(null),
        json!(true),
        json!(false),
        json!([]),
        json!({}),
        json!([0]),
    ];
    for n in [0u64, 1, 2, 3, (1 << 53) - 1, 1 << 53, u64::MAX] {
        values.push(json!(n));
    }
    values.extend([json!(-1), json!(1.0), json!(0.5)]);
    for s in [
        "",
        " ",
        "none",
        "x-a",
        "x-b",
        "x-",
        "x--a",
        "X-a",
        "a",
        "acme",
        "acme-",
        "a--b",
        "chat",
        "allow",
        "openai",
        "xai",
        "bedrock",
        "builder-agent",
        "generator",
        "decisions",
        "work",
        "label",
        "actor",
        "low",
        "green_commit",
        "finding",
        "verified",
        "code_change",
        "A text.",
        "two  spaces",
        " first",
        "last ",
        "a@b",
        "12345",
        "123456",
        "caf\u{e9}",
        "tab\t",
        "\u{7f}",
        "\u{0}",
        "~",
        "\"\\/<b>&",
        "platinum.decision",
        "work.event",
        "owner.names",
        "owner.word",
        "entropa.event",
        "explorer.event",
        "A/b:c.d_e-f",
    ] {
        values.push(json!(s));
    }
    for n in [15, 16, 17, 31, 32, 33, 34, 35, 40, 63, 64, 65, 200, 201] {
        values.push(json!(digits(n)));
        values.push(json!(format!("x-{}", digits(n - 2))));
    }
    let mut jobs = Vec::new();
    let old = [
        event_of(&v2::old_decision(&k, 1)),
        event_of(&v2::old_work(&k, 1, Handle::BuilderAgent)),
    ];
    let bases = [
        ("decisions", decisions(&k)),
        ("work", works(&k)),
        ("decisions", old[..1].to_vec()),
        ("work", old[1..].to_vec()),
    ];
    for (of, (ledger, base)) in bases.iter().enumerate() {
        for (at, record) in base.iter().enumerate() {
            // every field of the record, and of the block inside it
            let mut paths: Vec<Vec<String>> = Vec::new();
            for (f, v) in record.as_object().unwrap() {
                paths.push(vec![f.clone()]);
                for inner in v.as_object().into_iter().flatten() {
                    paths.push(vec![f.clone(), inner.0.clone()]);
                }
            }
            for path in &paths {
                let mut put = |what: String, change: &dyn Fn(&mut Value)| {
                    let mut changed = record.clone();
                    change(&mut changed);
                    // what follows is left out: it would be refused for its own sake, and hide what is said of this one
                    let what = format!("{ledger} {of} {at} {path:?} {what}");
                    // a work block is judged with the subject hash it had, and with the one it has now
                    if path[0] == "work" {
                        jobs.push((
                            of,
                            at,
                            format!("{what}, its own subject"),
                            changed.clone(),
                            true,
                        ));
                    }
                    jobs.push((of, at, what, changed, false));
                };
                fn holder<'a>(v: &'a mut Value, path: &[String]) -> &'a mut Value {
                    path[..path.len() - 1]
                        .iter()
                        .fold(v, |v, f| &mut v[f.as_str()])
                }
                let last = path.last().unwrap();
                for x in &values {
                    put(format!("= {x}"), &|v| {
                        holder(v, path)[last.as_str()] = x.clone()
                    });
                }
                put("gone".into(), &|v| {
                    holder(v, path).as_object_mut().unwrap().remove(last);
                });
                put("one more".into(), &|v| {
                    holder(v, path)["more"] = json!(null)
                });
            }
        }
    }
    let sound: Vec<Vec<Vec<u8>>> = bases
        .iter()
        .map(|(_, of)| {
            of.iter()
                .map(|v| {
                    let kind = v["kind"].as_str().unwrap();
                    encode_record(&signed(&k, v.clone(), false), Some(kind)).unwrap()
                })
                .collect()
        })
        .collect();
    let cases: Vec<Case> = std::thread::scope(|s| {
        let parts: Vec<_> = jobs
            .chunks(jobs.len().div_ceil(8))
            .map(|jobs| {
                let (k, bases, sound) = (&k, &bases, &sound);
                s.spawn(move || -> Vec<Case> {
                    jobs.iter()
                        .map(|(of, at, what, changed, subject)| {
                            // the label as it would be, so that a changed kind is judged for itself too
                            let label = changed["kind"].as_str().unwrap_or("platinum.decision");
                            let mut records = sound[*of][..*at].to_vec();
                            let text = signed(k, changed.clone(), *subject);
                            records.push(encode_record(&text, Some(label)).unwrap());
                            case(k, what, bases[*of].0, &records)
                        })
                        .collect()
                })
            })
            .collect();
        parts.into_iter().flat_map(|p| p.join().unwrap()).collect()
    });
    let (sound, refused) = agree("ir1", &cases);
    assert!(
        sound > 100 && refused > 1_000,
        "{sound} sound, {refused} refused"
    );
}

// Runs off Unix: no key file is made or read there, and the node core is asked in the place of the gate
#[test]
fn ir2_every_rule_over_a_whole_ledger_is_judged_the_same() {
    if !python_or_skip("ir2") {
        return;
    }
    let k = key();
    let r = |v: Value| v2::record(&k, &v);
    let d = |n, who, made_up, label| r(v2::decision(&k, n, who, made_up, label));
    let names = |who, made_up| r(v2::names(&k, "decisions", who, made_up));
    let word = |list, w: &str| r(v2::word(&k, list, w, None));
    let (old, old_work) = (
        v2::old_decision(&k, 1),
        v2::old_work(&k, 1, Handle::BuilderAgent),
    );
    let words = |n: usize, list: &'static str| -> Vec<Vec<u8>> {
        (0..n).map(|i| word(list, &format!("x-w{i}"))).collect()
    };
    let first = || vec![names(A, false)];
    let good = vec![
        old.clone(),
        names(A, false),
        word("label", "x-a"),
        d(1, A, false, "x-a"),
    ];
    let mut cases = Vec::new();
    let mut add = |what: &str, records: Vec<Vec<u8>>| {
        for ledger in ["decisions", "work"] {
            cases.push(case(
                &k,
                format!("{what}, read as {ledger}"),
                ledger,
                &records,
            ));
        }
    };
    add("no record", vec![]);
    add("version 1", vec![old.clone(), old.clone()]);
    add("version 1 work", vec![old_work.clone()]);
    add(
        "both versions of one kind of ledger",
        vec![old_work.clone(), old.clone()],
    );
    add("mixed", good.clone());
    add(
        "version 1 after version 2",
        [good.clone(), vec![old.clone()]].concat(),
    );
    add("a decision before the names", vec![d(1, A, false, "chat")]);
    add("a word before the names", vec![word("label", "x-a")]);
    add(
        "the word after its use",
        vec![names(A, false), d(1, A, false, "x-a"), word("label", "x-a")],
    );
    add(
        "the word in another list",
        vec![
            names(A, false),
            word("reason", "x-a"),
            d(1, A, false, "x-a"),
        ],
    );
    add(
        "a word of a work ledger",
        vec![names(A, false), word("actor", "x-a")],
    );
    add(
        "new names",
        vec![names(A, false), names(None, true), d(1, None, true, "chat")],
    );
    add(
        "the old names after new ones",
        vec![names(A, false), names(None, true), d(1, A, false, "chat")],
    );
    add(
        "a work record between decisions",
        vec![
            names(A, false),
            r(v2::work(&k, 1, A, false, "builder-agent")),
        ],
    );
    add(
        "a decision between work records",
        vec![r(v2::names(&k, "work", A, false)), d(1, A, false, "chat")],
    );
    add(
        "the other mark",
        vec![names(A, false), d(1, A, true, "chat")],
    );
    for n in [7, 8, 9] {
        add(&format!("names set {n} times"), vec![names(A, false); n]);
    }
    for n in [4, 5] {
        add(
            &format!("a word defined {n} times"),
            [first(), vec![word("label", "x-a"); n]].concat(),
        );
    }
    for n in [64, 65] {
        add(
            &format!("{n} words"),
            [first(), words(n, "label"), vec![word("label", "x-w0")]].concat(),
        );
    }
    add(
        "64 words and one of another list",
        [first(), words(64, "label"), words(1, "reason")].concat(),
    );
    // the gate asks this of a work ledger on top of what the node core asks: no event of one writer, time and work block twice
    let old_by = |n, writer| v2::old_work(&k, n, writer);
    let (bob, eve) = (Handle::BuilderAgent, Handle::CriticAgent);
    let new_by = |n, made_up, actor| r(v2::work(&k, n, A, made_up, actor));
    let named = |made_up| r(v2::names(&k, "work", A, made_up));
    let mut later = v2::work(&k, 1, A, false, "builder-agent");
    later["ts"] = json!(v2::TS + 1);
    let one = new_by(1, false, "builder-agent");
    for (what, records) in [
        ("two work events", vec![old_by(1, bob), old_by(2, bob)]),
        ("one twice", vec![old_by(1, bob), old_by(1, bob)]),
        (
            "one twice, one between",
            vec![old_by(1, bob), old_by(2, bob), old_by(1, bob)],
        ),
        ("one of two writers", vec![old_by(1, bob), old_by(1, eve)]),
        (
            "one twice, version 2",
            vec![named(false), one.clone(), one.clone()],
        ),
        (
            "one of two writers, version 2",
            vec![named(false), one.clone(), new_by(1, false, "critic-agent")],
        ),
        (
            "one again a second later",
            vec![named(false), one.clone(), r(later)],
        ),
        (
            "one in each version",
            vec![old_by(1, bob), named(false), one.clone()],
        ),
        (
            "one under each name",
            vec![
                named(false),
                one,
                named(true),
                new_by(1, true, "builder-agent"),
            ],
        ),
    ] {
        add(what, records);
    }
    let payload = v2::signed(&k, v2::decision(&k, 1, A, false, "chat"));
    for label in [None, Some(""), Some("work.event"), Some("owner.names")] {
        let one = encode_record(&payload, label).unwrap();
        add(&format!("label {label:?}"), vec![names(A, false), one]);
    }
    let own = |p: &str| encode_record(p, Some("platinum.decision")).unwrap();
    let (payload_1, _) = decode_record(&old).unwrap();
    for (before, payload, word, escaped) in [
        (first(), &payload, "chat", "\\u0063hat"),
        (vec![], &payload_1, "nl_query", "\\u006el_query"),
    ] {
        for (what, p) in [
            ("as it is", payload.clone()),
            ("a space more", payload.replacen(',', ", ", 1)),
            ("a line end more", format!("{payload}\n")),
            ("a key twice", payload.replacen('{', "{\"v\":2,", 1)),
            (
                "a letter written another way",
                payload.replacen(word, escaped, 1),
            ),
            ("not JSON", payload[1..].to_string()),
            ("a list", format!("[{payload}]")),
            ("nested deep", "[".repeat(5_000)),
            ("a number", "2".to_string()),
            ("nothing", String::new()),
        ] {
            add(
                &format!("{word}: {what}"),
                [before.clone(), vec![own(&p)]].concat(),
            );
        }
    }
    for (f, name, text) in [
        ("tenant", None, "handle"),
        ("handle", None, "tenant"),
        ("tenant", Some("acme"), "handle"),
        ("handle", Some("bot"), "tenant"),
    ] {
        let mut n = v2::names(&k, "decisions", None, false);
        n[f] = json!(name);
        n[format!("{f}_text")] = json!("A text.");
        add(
            &format!("{f} {name:?} with a description, no {text}"),
            vec![r(n)],
        );
    }
    // the hints of a signature are 55 places, the rest of them zero, and then six counts: a rest that is not zero is refused
    let hint = |at_end: usize| {
        let mut e: Value = serde_json::from_str(&payload).unwrap();
        let mut sig = hex::decode(e["sig"].as_str().unwrap()).unwrap();
        let at = sig.len() - at_end;
        assert!(
            at_end != 7 || sig[at] == 0,
            "this place is in use: take another event"
        );
        sig[at] ^= 1;
        e["sig"] = json!(hex::encode(sig));
        v2::text(&e)
    };
    for at_end in [1, 6, 7] {
        add(
            &format!("the byte {at_end} from the end of a signature"),
            vec![names(A, false), own(&hint(at_end))],
        );
    }
    let whole = own(&payload);
    add(
        "a byte after a record",
        vec![names(A, false), [&whole[..], b"\0"].concat()],
    );
    add(
        "a record cut short",
        vec![names(A, false), whole[..whole.len() - 1].to_vec()],
    );
    for at in [0, 1, 4, 5, whole.len() / 2] {
        let mut other = whole.clone();
        other[at] ^= 1;
        add(&format!("byte {at} changed"), vec![names(A, false), other]);
    }
    let stranger = Probe::from_signing_key_hex(&"30".repeat(32)).unwrap();
    add(
        "another key",
        vec![
            names(A, false),
            v2::record(&stranger, &v2::decision(&stranger, 1, A, false, "chat")),
        ],
    );
    add(
        "another key under this name",
        vec![
            names(A, false),
            v2::record(&stranger, &v2::decision(&k, 1, A, false, "chat")),
        ],
    );
    add(
        "this key under another name",
        vec![
            names(A, false),
            v2::record(&k, &v2::decision(&stranger, 1, A, false, "chat")),
        ],
    );
    let (sound, refused) = agree("ir2", &cases);
    assert!(
        sound >= 9 && refused >= 60,
        "{sound} sound, {refused} refused"
    );
}

// Runs off Unix: no key file is made or read there, and the node core is asked in the place of the gate
#[test]
fn ir3_every_checkpoint_and_every_line_is_judged_the_same() {
    if !python_or_skip("ir3") {
        return;
    }
    let k = key();
    let records: Vec<Vec<u8>> = vec![
        v2::old_decision(&k, 1),
        v2::record(&k, &v2::names(&k, "decisions", A, false)),
        v2::record(&k, &v2::decision(&k, 1, A, false, "chat")),
        v2::record(&k, &v2::decision(&k, 2, A, false, "chat")),
        v2::record(&k, &v2::decision(&k, 3, A, false, "chat")),
    ];
    let leaves: Vec<_> = records.iter().map(|r| merkle::leaf_hash(r)).collect();
    // one of version 1 and then the chain of version 2
    let first = under_one(&k, &records[..1]);
    let (mut lines, mut prev) = (vec![first.trim_end().to_string()], [0u8; 32]);
    for n in 2..=5usize {
        let root = merkle::root(&leaves[..n]).unwrap();
        let c = sign_v2(&k, n as u64 - 1, &prev, &root, n, v2::TS).unwrap();
        prev = c.chain_digest();
        lines.push(serde_json::to_string(&c).unwrap());
    }
    let good = hex_lines(&records);
    let v1 = |n: usize| {
        let root = merkle::root(&leaves[..n]).unwrap();
        serde_json::to_string(&sign_checkpoint(&k, &root, n, v2::TS).unwrap()).unwrap()
    };
    let chain = |sizes: &[usize]| -> Vec<String> {
        let mut prev = [0u8; 32];
        let mut out = Vec::new();
        for (i, n) in sizes.iter().enumerate() {
            let root = merkle::root(&leaves[..*n]).unwrap();
            let c = sign_v2(&k, i as u64 + 1, &prev, &root, *n, v2::TS).unwrap();
            prev = c.chain_digest();
            out.push(serde_json::to_string(&c).unwrap());
        }
        out
    };
    let mut cases = Vec::new();
    let mut add = |what: String, records: &str, checkpoints: &str| {
        cases.push(Case {
            what,
            ledger: "decisions",
            records: records.to_string(),
            checkpoints: checkpoints.to_string(),
        });
    };
    let join = |l: &[String]| -> String { l.iter().map(|x| format!("{x}\n")).collect() };
    add("sound".into(), &good, &join(&lines));
    // each of these is rightly signed and matches the records; only the order is in question
    for sizes in [&[5][..], &[1, 5], &[3, 2, 5], &[2, 2, 5], &[5, 5], &[5, 4]] {
        let old: Vec<String> = sizes.iter().map(|n| v1(*n)).collect();
        add(format!("version 1 over {sizes:?}"), &good, &join(&old));
        let new = chain(sizes);
        add(format!("version 2 over {sizes:?}"), &good, &join(&new));
        for (what, l) in [
            ("version 1 after them", [new.clone(), vec![v1(5)]].concat()),
            ("version 1 before them", [vec![v1(1)], new.clone()].concat()),
        ] {
            add(
                format!("version 2 over {sizes:?}, {what}"),
                &good,
                &join(&l),
            );
        }
    }
    for i in 0..lines.len() {
        let mut l = lines.clone();
        let one = l.remove(i);
        add(format!("without checkpoint {i}"), &good, &join(&l));
        l.insert(i, one.clone());
        l.insert(i, one);
        add(format!("checkpoint {i} twice"), &good, &join(&l));
        if i > 0 {
            let mut l = lines.clone();
            l.swap(i, i - 1);
            add(format!("checkpoint {i} before {}", i - 1), &good, &join(&l));
        }
        for f in [
            "root",
            "size",
            "timestamp",
            "proposer_pubkey",
            "signature",
            "counter",
            "prev",
        ] {
            let was: Value = serde_json::from_str(&lines[i]).unwrap();
            for x in [
                json!(null),
                json!(0),
                json!(1),
                json!(7),
                json!(1u64 << 53),
                json!(1.0),
                json!("00"),
                json!("ab".repeat(32)),
            ] {
                let mut v = was.clone();
                v[f] = x.clone();
                let mut l = lines.clone();
                l[i] = v.to_string();
                add(format!("checkpoint {i} {f} = {x}"), &good, &join(&l));
            }
            if let Some(text) = was[f].as_str() {
                for changed in [
                    text.to_uppercase(),
                    format!("{}0", &text[..text.len() - 1]),
                    format!("{text}00"),
                ] {
                    let mut v = was.clone();
                    v[f] = json!(changed);
                    let mut l = lines.clone();
                    l[i] = v.to_string();
                    add(format!("checkpoint {i} {f}, other text"), &good, &join(&l));
                }
            }
        }
        for (what, with) in [("a space", " "), ("two spaces", "  "), ("a return", "\r")] {
            let mut l = lines.clone();
            l[i].push_str(with);
            add(format!("checkpoint {i} and {what}"), &good, &join(&l));
        }
    }
    for i in [0, 1] {
        let mut l = lines.clone();
        l[i] = l[i].replacen('{', "{\"size\":1,", 1);
        add(format!("checkpoint {i}, a key twice"), &good, &join(&l));
    }
    let all = join(&lines);
    add("the last newline gone".into(), &good, all.trim_end());
    add("an empty line".into(), &good, &format!("{all}\n"));
    for rest in ["0", "{", "{}", " "] {
        add(
            format!("{rest:?} after the last checkpoint"),
            &good,
            &format!("{all}{rest}"),
        );
        add(
            format!("{rest:?} after the last record"),
            &format!("{good}{rest}"),
            &all,
        );
    }
    add("no checkpoints".into(), &good, "");
    add("no records".into(), "", &all);
    add("a record cut".into(), good.trim_end(), &all);
    add(
        "a record line in capitals".into(),
        &good.to_uppercase(),
        &all,
    );
    add("an empty record line".into(), &format!("{good}\n"), &all);
    add("half a byte".into(), &format!("{good}0\n"), &all);
    let text: Vec<&str> = good.lines().collect();
    for i in 0..text.len() {
        let mut l = text.clone();
        l.remove(i);
        add(
            format!("without record {i}"),
            &format!("{}\n", l.join("\n")),
            &all,
        );
    }
    let (sound, refused) = agree("ir3", &cases);
    assert!(
        sound >= 3 && refused >= 200,
        "{sound} sound, {refused} refused"
    );
}

/// Which fields each work event has, has not, or may have, and how many counts it takes: asked of every event in both versions.
// Runs off Unix: no key file is made or read there, and the node core is asked in the place of the gate
#[test]
fn ir4_every_shape_of_a_work_event_is_judged_the_same() {
    if !python_or_skip("ir4") {
        return;
    }
    let k = key();
    let (c, h) = ("ab".repeat(20), "cd".repeat(32));
    let set = [
        ("id", json!("f-1")),
        ("commit", json!(c)),
        ("other_commit", json!(c)),
        ("sha256", json!(h)),
        ("other_sha256", json!(h)),
        ("pr", json!(1)),
        ("severity", json!("high")),
    ];
    // the fields each event needs, and counts it takes
    let events: [(&str, &[&str], Value); 9] = [
        ("stage_accepted", &["id", "commit"], json!([])),
        ("pr_opened", &["commit", "pr"], json!([])),
        ("pr_merged", &["commit", "pr"], json!([])),
        ("site_released", &["commit", "sha256"], json!([])),
        ("red_commit", &["commit", "sha256"], json!([1, 2])),
        ("green_commit", &["commit", "other_commit"], json!([2, 0])),
        ("test_run", &["commit", "sha256"], json!([1, 2, 3])),
        (
            "sealed_run",
            &["commit", "sha256", "other_sha256"],
            json!([]),
        ),
        ("finding", &["id", "severity"], json!([])),
    ];
    let counts = [
        json!([]),
        json!([0]),
        json!([1]),
        json!([0, 0]),
        json!([1, 0]),
        json!([0, 1]),
        json!([1, 1]),
        json!([1, 2]),
        json!([2, 1]),
        json!([0, 0, 0]),
        json!([3, 2, 1]),
        json!([1, 2, 3, 4]),
    ];
    let names = v2::record(&k, &v2::names(&k, "work", A, false));
    let (new, old) = (
        v2::work(&k, 1, A, false, "builder-agent"),
        event_of(&v2::old_work(&k, 1, Handle::BuilderAgent)),
    );
    let mut cases = Vec::new();
    for (event, needs, right) in &events {
        let mut block = new["work"].clone();
        block["event"] = json!(event);
        block["counts"] = right.clone();
        for (f, v) in &set {
            block[f] = if needs.contains(f) {
                v.clone()
            } else {
                json!(null)
            };
        }
        let mut blocks = vec![("as it should be".to_string(), block.clone())];
        for (f, v) in &set {
            let mut other = block.clone();
            other[f] = if block[f].is_null() {
                v.clone()
            } else {
                json!(null)
            };
            blocks.push((format!("{f} = {}", other[f]), other));
        }
        for n in &counts {
            let mut other = block.clone();
            other["counts"] = n.clone();
            blocks.push((format!("counts = {n}"), other));
        }
        for (what, block) in blocks {
            for (base, before) in [(&new, vec![names.clone()]), (&old, vec![])] {
                let mut e = base.clone();
                e["work"] = block.clone();
                let one = encode_record(&signed(&k, e, true), Some("work.event")).unwrap();
                let what = format!("{event} {what}, version {}", base["v"]);
                cases.push(case(&k, what, "work", &[before, vec![one]].concat()));
            }
        }
    }
    let (sound, refused) = agree("ir4", &cases);
    // both versions of nine events as they should be are among the sound ones
    assert!(
        sound >= 18 && refused >= 200,
        "{sound} sound, {refused} refused"
    );
}

/// The page with the exact bytes names every built-in word and no other, and both readers take each of them where it belongs. The names
/// it calls refused are refused by both.
// Runs off Unix: no key file is made or read there, and the node core is asked in the place of the gate
#[test]
fn ir5_the_words_on_the_page_are_those_of_both_readers() {
    if !python_or_skip("ir5") {
        return;
    }
    let k = key();
    let page = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/LEDGER-FORMAT.md");
    let page = std::fs::read_to_string(page).unwrap();
    let mut on_page: Vec<(u8, &str, Vec<&str>)> = Vec::new();
    for line in page.lines() {
        let Some(rest) = line.strip_prefix("- version ") else {
            continue;
        };
        let (version, rest) = rest.split_once(", `").unwrap();
        let (field, words) = rest.split_once("`: `").unwrap();
        let words = words.strip_suffix('`').unwrap().split(' ').collect();
        on_page.push((version.parse().unwrap(), field, words));
    }
    fn all<T: Copy>(of: &[T], text: fn(T) -> &'static str) -> Vec<&'static str> {
        of.iter().map(|x| text(*x)).collect()
    }
    let program = [
        (2, "label", WordList::Label.built_in().to_vec()),
        (2, "reason", WordList::Reason.built_in().to_vec()),
        (2, "provider", WordList::Provider.built_in().to_vec()),
        (2, "actor", WordList::Actor.built_in().to_vec()),
        (1, "tenant", all(Tenant::ALL, |x| x.as_str())),
        (1, "handle", all(Handle::ALL, |x| x.as_str())),
        (1, "label", all(LabelCode::ALL, |x| x.as_str())),
        (1, "reason", all(ReasonCode::ALL, |x| x.as_str())),
        (1, "provider", all(Provider::ALL, |x| x.as_str())),
    ];
    assert_eq!(on_page.len(), program.len());
    let mut cases = Vec::new();
    for ((version, field, words), (v, f, mut have)) in on_page.into_iter().zip(program) {
        have.sort_unstable();
        assert_eq!((version, field, &words), (v, f, &have), "the page");
        let ledger = if field == "actor" {
            "work"
        } else {
            "decisions"
        };
        for word in words {
            let mut records = Vec::new();
            let mut e = if version == 1 {
                event_of(&v2::old_decision(&k, 1))
            } else {
                records.push(v2::record(&k, &v2::names(&k, ledger, A, false)));
                match ledger {
                    "work" => v2::work(&k, 1, A, false, word),
                    _ => v2::decision(&k, 1, A, false, "chat"),
                }
            };
            match field {
                "provider" => e["agent"][field] = json!(word),
                _ => e[field] = json!(word),
            }
            let kind = e["kind"].as_str().unwrap().to_string();
            records.push(encode_record(&signed(&k, e, false), Some(&kind)).unwrap());
            let what = format!("version {version} {field} {word}");
            cases.push(case(&k, what, ledger, &records));
        }
    }
    let (_, refused) = agree("ir5", &cases);
    assert_eq!(refused, 0, "a word on the page is refused by both");
    let (_, rest) = page.split_once("not one of `").unwrap();
    let not_a_name: Vec<&str> = rest.split_once('`').unwrap().0.split_whitespace().collect();
    assert_eq!(not_a_name.len(), 13);
    let cases: Vec<Case> = ["tenant", "handle"]
        .iter()
        .flat_map(|f| not_a_name.iter().map(move |w| (f, w)))
        .map(|(f, w)| {
            let mut n = v2::names(&k, "decisions", A, false);
            n[f] = json!(w);
            case(&k, format!("{f} {w}"), "decisions", &[v2::record(&k, &n)])
        })
        .collect();
    let (sound, _) = agree("ir5-names", &cases);
    assert_eq!(sound, 0, "a refused name is taken by both");
}

/// The answers of the Python reader to these lines on its standard input, and how it ended.
fn many(input: &[u8]) -> (Vec<String>, bool) {
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/ledger_reader/read_ledger.py");
    let mut python = Command::new(python().unwrap())
        .args(["-B", script.to_str().unwrap(), "--many"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = python.stdin.take().unwrap().write_all(input);
    let out = python.wait_with_output().unwrap();
    let said = String::from_utf8(out.stdout).unwrap();
    (
        said.lines().map(str::to_string).collect(),
        out.status.success(),
    )
}

/// Ledgers, made by `ledger`, with a file in them that may not be read or a link to nowhere.
#[cfg(unix)]
fn not_readable(ledger: &dyn Fn(&str) -> PathBuf) -> Vec<(&'static str, PathBuf)> {
    use std::os::unix::fs::PermissionsExt;
    let mut out = Vec::new();
    for (what, file) in [
        ("records that may not be read", "records.log"),
        ("checkpoints that may not be read", "checkpoints.log"),
    ] {
        let d = ledger(file);
        let p = d.join(file);
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
        // whoever may read everything can read it all the same
        if std::fs::read(&p).is_err() {
            out.push((what, d));
        }
    }
    let d = ledger("link");
    std::fs::remove_file(d.join("checkpoints.log")).unwrap();
    std::os::unix::fs::symlink("nowhere", d.join("checkpoints.log")).unwrap();
    out.push(("a link to nowhere", d));
    out
}

#[test]
fn ir6_what_cannot_be_read_is_refused_with_a_reason_and_the_next_line_is_answered() {
    if !python_or_skip("ir6") {
        return;
    }
    let k = key();
    let top = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "two-readers-ir6-{}",
        &Probe::spawn().pubkey_hex()[..16]
    ));
    let ledger = |name: &str| {
        let d = top.join(name);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("records.log"), "").unwrap();
        std::fs::write(d.join("checkpoints.log"), "").unwrap();
        d
    };
    let good = ledger("good");
    let pubkey = k.pubkey_hex();
    let not_text = top.join("not-text.key");
    std::fs::write(&not_text, [0xff, 0xfe, 0x00]).unwrap();
    let folder_there = ledger("folder-there");
    std::fs::remove_file(folder_there.join("checkpoints.log")).unwrap();
    std::fs::create_dir(folder_there.join("checkpoints.log")).unwrap();
    let line = |folder: &Path, kind: &str, key: &str| {
        format!("{}\t{kind}\t{key}\n", folder.display()).into_bytes()
    };
    let long = "a".repeat(990);
    let mut bad: Vec<(&str, Vec<u8>)> = vec![
        ("an empty line", b"\n".to_vec()),
        ("one part", b"one\n".to_vec()),
        ("two parts", b"one\tdecisions\n".to_vec()),
        ("four parts", b"one\tdecisions\tkey\tmore\n".to_vec()),
        ("another kind", line(&good, "council", &pubkey)),
        ("no kind", line(&good, "", &pubkey)),
        (
            "a key file that is not text",
            line(&good, "decisions", not_text.to_str().unwrap()),
        ),
        (
            "a key that is a folder",
            line(&good, "decisions", good.to_str().unwrap()),
        ),
        ("no key", line(&good, "decisions", "")),
        (
            "a key name too long for a file",
            line(&good, "decisions", &long),
        ),
        ("a zero byte in the key", line(&good, "decisions", "a\0b")),
        (
            "a zero byte in the folder",
            b"a\0b\tdecisions\tkey\n".to_vec(),
        ),
        (
            "bytes that are not text",
            b"\xff\xfe\tdecisions\tkey\n".to_vec(),
        ),
        (
            "a folder that is not there",
            line(&top.join("gone"), "decisions", &pubkey),
        ),
        (
            "a folder in place of a file",
            line(&folder_there, "decisions", &pubkey),
        ),
    ];
    #[cfg(unix)]
    for (what, d) in not_readable(&ledger) {
        bad.push((what, line(&d, "decisions", &pubkey)));
    }
    // each between two sound ones
    let mut input = line(&good, "decisions", &pubkey);
    for (_, text) in &bad {
        input.extend_from_slice(text);
        input.extend_from_slice(&line(&good, "decisions", &pubkey));
    }
    let (said, ended_well) = many(&input);
    assert_eq!(
        said.first().map(String::as_str),
        Some("OK records=0 checkpoints=0")
    );
    for (i, (what, _)) in bad.iter().enumerate() {
        let answer = said.get(1 + 2 * i).map_or("no answer", String::as_str);
        let reason = answer.strip_prefix("REFUSED ").unwrap_or("");
        assert!(reason.len() > 5, "{what}: {answer}");
        assert_eq!(said.get(2 + 2 * i), said.first(), "after {what}");
    }
    assert!(ended_well && said.len() == 1 + 2 * bad.len(), "{said:?}");
    std::fs::remove_dir_all(&top).unwrap();
}

/// Every form of a checkpoint line that keeps its values and is not the one the program writes.
fn other_forms(line: &str) -> Vec<(String, String)> {
    let v: serde_json::Map<String, Value> = serde_json::from_str(line).unwrap();
    // a value that is changed and written again stays in its place, so the cases of ir3 are judged by the value and not by the order
    assert_eq!(serde_json::to_string(&v).unwrap(), line);
    let mut out = Vec::new();
    for (at, c) in line.char_indices().filter(|(_, c)| "{}:,".contains(*c)) {
        for (what, space) in [
            ("a space", " "),
            ("a tab", "\t"),
            ("a carriage return", "\r"),
        ] {
            for (side, i) in [("before", at), ("after", at + 1)] {
                let text = format!("{}{space}{}", &line[..i], &line[i..]);
                out.push((format!("{what} {side} the {c} at {at}"), text));
            }
        }
    }
    let fields: Vec<String> = v.iter().map(|(k, x)| format!("\"{k}\":{x}")).collect();
    for i in 1..fields.len() {
        let mut f = fields.clone();
        f.swap(i, i - 1);
        out.push((
            format!("field {i} before the one before it"),
            format!("{{{}}}", f.join(",")),
        ));
    }
    for (k, x) in &v {
        let first = u32::from(k.as_bytes()[0]);
        let name = line.replacen(
            &format!("\"{k}\""),
            &format!("\"\\u{first:04x}{}\"", &k[1..]),
            1,
        );
        out.push((format!("an escape in the name {k}"), name));
        if let Some(s) = x.as_str() {
            let first = u32::from(s.as_bytes()[0]);
            let text = line.replacen(
                &format!("\"{s}\""),
                &format!("\"\\u{first:04x}{}\"", &s[1..]),
                1,
            );
            out.push((format!("an escape in the value of {k}"), text));
        }
    }
    out
}

#[test]
fn ir7_a_checkpoint_line_in_another_form_is_refused_by_both() {
    if !python_or_skip("ir7") {
        return;
    }
    let k = key();
    let records = vec![
        v2::old_decision(&k, 1),
        v2::record(&k, &v2::names(&k, "decisions", A, false)),
        v2::record(&k, &v2::decision(&k, 1, A, false, "chat")),
    ];
    let leaves: Vec<_> = records.iter().map(|r| merkle::leaf_hash(r)).collect();
    let mut lines = vec![under_one(&k, &records[..1]).trim_end().to_string()];
    let mut prev = [0u8; 32];
    for n in 2..=3usize {
        let root = merkle::root(&leaves[..n]).unwrap();
        let c = sign_v2(&k, n as u64 - 1, &prev, &root, n, v2::TS).unwrap();
        prev = c.chain_digest();
        lines.push(serde_json::to_string(&c).unwrap());
    }
    let with = |what: String, lines: &[String]| Case {
        what,
        ledger: "decisions",
        records: hex_lines(&records),
        checkpoints: lines.iter().map(|l| format!("{l}\n")).collect(),
    };
    let mut cases = vec![with("sound".into(), &lines)];
    for i in 0..lines.len() {
        for (what, text) in other_forms(&lines[i]) {
            assert_ne!(text, lines[i], "{what}");
            let mut l = lines.clone();
            l[i] = text;
            cases.push(with(format!("checkpoint {i}: {what}"), &l));
        }
    }
    let said = both("ir7", &cases);
    assert!(
        said[0].0.starts_with("OK ") && said[0].0 == said[0].1,
        "{:?}",
        said[0]
    );
    let taken: Vec<String> = cases[1..]
        .iter()
        .zip(&said[1..])
        .filter(|(_, (ours, theirs))| {
            !(ours.starts_with("REFUSED ") && theirs.starts_with("REFUSED "))
        })
        .map(|(c, (ours, theirs))| format!("{}: {ours} / {theirs}", c.what))
        .collect();
    assert!(
        taken.is_empty(),
        "{} of {} taken by one of the two or by both, the first: {}",
        taken.len(),
        cases.len() - 1,
        taken[0]
    );
}
