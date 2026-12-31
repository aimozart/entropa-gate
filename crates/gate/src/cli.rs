//! The command line: `init --dir D`, `record --dir D` (one JSON request on stdin), `verify --dir D [--log-key FINGERPRINT]`,
//! `status --dir D [--config C]`, `names` and `word` (see `owner.rs`), and `work ...` (work records and approvals, see [`crate::work`]).
use crate::config::Config;
use crate::opts::{self, Spec};
use crate::{input, keys, node, owner, GateError};
use entropa_ledger::{BodyV2, LedgerKind};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

/// Run the command line; returns the exit code (0 ok, 1 refused or failed, 2 usage). Errors are short and never echo input.
pub fn run(args: &[String], stdin: &mut dyn Read, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let usage = |err: &mut dyn Write| {
        let _ = writeln!(err, "usage: entropa-gate --version   |   entropa-gate init|record|verify|status|explorer --dir DIR [--config FILE] [--out DIR] [--log-key FINGERPRINT]   (record reads one JSON request on stdin)   |   entropa-gate names|word --dir DIR ...");
        2
    };
    if args.len() == 1 && args[0] == "--version" {
        let _ = writeln!(out, "entropa-gate {}", env!("CARGO_PKG_VERSION"));
        return 0;
    }
    if args.first().map(String::as_str) == Some("licence") {
        return licence_cmd(args, out, err);
    }
    if args.first().map(String::as_str) == Some("pack") {
        return crate::pack_cmd::run(args, out, err);
    }
    if args.first().map(String::as_str) == Some("work") {
        return work_cmd(args, stdin, out, err);
    }
    if matches!(args.first().map(String::as_str), Some("check" | "anchor")) {
        return crate::check::run(args, out, err);
    }
    if matches!(args.first().map(String::as_str), Some("names" | "word")) {
        return owner::run(args, now(), out, err);
    }
    let init_once = [&["--dir"][..], &owner::NAME_OPTIONS].concat();
    let spec = match args.first().map(String::as_str) {
        Some("init") => Some(Spec {
            once: &init_once,
            many: &[],
            flags: &owner::NO_NAME,
        }),
        Some("record") => Some(Spec {
            once: &["--dir"],
            many: &[],
            flags: &[],
        }),
        Some("verify") => Some(Spec {
            once: &["--dir", "--log-key"],
            many: &[],
            flags: &[],
        }),
        Some("status") => Some(Spec {
            once: &["--dir", "--config"],
            many: &[],
            flags: &[],
        }),
        Some("explorer") => Some(Spec {
            once: &["--dir", "--config", "--out", "--log-key"],
            many: &[],
            flags: &[],
        }),
        _ => None,
    };
    // an unknown option, an extra word or a repeated option is a usage error, never ignored
    let Some(given) = spec.and_then(|sp| opts::parse(&args[1..], &sp)) else {
        return usage(err);
    };
    let (Some(cmd), Some(dir)) = (args.first(), flag(args, "--dir")) else {
        return usage(err);
    };
    let dir = PathBuf::from(dir);
    // a pinned log key that is not a fingerprint is a usage error, like any other malformed option
    let pin = flag(args, "--log-key");
    if pin.as_deref().is_some_and(|p| !is_fingerprint(p)) {
        return usage(err);
    }
    // what the decision ledger is before this command; none of these changes it
    let version_1 = (!owner::is_switched(&dir.join("ledger"))).then_some(owner::VERSION_1);
    let mut code = 0;
    let result: Result<String, GateError> = match cmd.as_str() {
        "init" => {
            // the names of a new ledger: all of them, or none
            let named = (owner::NAME_OPTIONS.iter().any(|o| given.one(o).is_some()))
                || owner::NO_NAME.iter().any(|o| given.flag(o));
            let names = owner::names_of(&given, LedgerKind::Decisions);
            if named && names.is_none() {
                return usage(err);
            }
            // looked at before a key is made
            if let Some(Err(e)) = names.as_ref().map(owner::names_have_form) {
                let _ = writeln!(err, "{e}");
                return 1;
            }
            // what a stopped init left beside the key, one line for each name
            for l in entropa_nodecore::node_files::sweep_key_copies(&dir) {
                let _ = writeln!(out, "{l}");
            }
            keys::init(&dir).and_then(|()| match names {
                None => Ok("initialised".to_string()),
                Some(n) => owner::write(&dir, LedgerKind::Decisions, BodyV2::Names(n), now())
                    .map(|_| "initialised\nnames set: record 0".to_string())
                    .map_err(|e| {
                        GateError::Io(format!(
                            "initialised, but the names were not set ({e}); set them with `entropa-gate names`"
                        ))
                    }),
            })
        }
        "record" => {
            let mut buf = Vec::new();
            let _ = stdin
                .take(node::MAX_REQUEST_BYTES as u64 + 1)
                .read_to_end(&mut buf);
            match String::from_utf8(buf) {
                Ok(s) => node::record(&dir, &s).map(|r| r.to_json()),
                Err(_) => Err(GateError::Invalid("request is not UTF-8".into())),
            }
        }
        "verify" => pinned(&dir, pin.as_deref())
            .and_then(|verdict| node::verify_and_names(&dir).map(|ok| format!("{ok}\n{verdict}"))),
        "explorer" => pinned(&dir, pin.as_deref()).and_then(|verdict| {
            let (verified, lines) = explorer_cmd(args, &dir)?;
            if !verified {
                code = 1;
                let _ = writeln!(err, "the ledger is not verified, and the page says so; `entropa-gate verify` gives the reason");
            }
            Ok(format!("{lines}\n{verdict}"))
        }),
        "status" => node::status(&dir).and_then(|s| {
            let org = match flag(args, "--config") {
                Some(p) => {
                    let t = input::text(Path::new(&p), "the config").map_err(GateError::Io)?;
                    format!("org: {}\n", Config::parse(&t)?.org_name)
                }
                None => String::new(),
            };
            // one line, as ever
            let version = version_1.map_or(String::new(), |v| format!("; {v}"));
            let _ = writeln!(
                err,
                "counted only, not verified, run `entropa-gate verify`{version}"
            );
            let mut lines = format!(
                "{org}records: {}\ncheckpoints: {}\nkey_id: {}\npubkey: {}",
                s.records, s.checkpoints, s.key_id, s.pubkey
            );
            for l in node::status_names(&dir)? {
                lines.push_str(&format!("\n{l}"));
            }
            Ok(lines)
        }),
        _ => return usage(err),
    };
    match result {
        Ok(s) => {
            let _ = writeln!(out, "{s}");
            if let (Some(v), "record" | "verify") = (version_1, cmd.as_str()) {
                let _ = writeln!(err, "{v}");
            }
            code
        }
        Err(e) => {
            let _ = writeln!(err, "{e}");
            1
        }
    }
}

/// The verdict line on the log key: `Unpinned (no key given)` without a pin, `Verified against log key FINGERPRINT` when the
/// node's log key is the pinned one, and a refusal (before anything is verified or written) when it is another key.
fn pinned(dir: &std::path::Path, pin: Option<&str>) -> Result<String, GateError> {
    let Some(pin) = pin else {
        return Ok("Unpinned (no key given)".to_string());
    };
    let fp = node::key_id(dir)?;
    if fp == pin {
        Ok(format!("Verified against log key {fp}"))
    } else {
        Err(GateError::Verify(format!(
            "the ledger's log key {fp} is not the pinned key"
        )))
    }
}

/// As [`pinned`] for a work ledger: the key is the one in the copy's `node.pub` (an export carries no private key).
fn work_pinned(dir: &std::path::Path, pin: Option<&str>) -> Result<String, GateError> {
    let Some(pin) = pin else {
        return Ok("Unpinned (no key given)".to_string());
    };
    let fp = crate::work::log_key_id(dir)?;
    if fp == pin {
        Ok(format!("Verified against log key {fp}"))
    } else {
        Err(GateError::Verify(format!(
            "the ledger's log key {fp} is not the pinned key"
        )))
    }
}

/// A log key fingerprint as `--log-key` takes it: exactly 16 lower-case hex digits.
fn is_fingerprint(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Writes the page; whether the ledger verified, and the lines to print.
fn explorer_cmd(args: &[String], dir: &std::path::Path) -> Result<(bool, String), GateError> {
    let cfg_path = flag(args, "--config")
        .ok_or_else(|| GateError::Invalid("explorer needs --config FILE".into()))?;
    let out =
        flag(args, "--out").ok_or_else(|| GateError::Invalid("explorer needs --out DIR".into()))?;
    let text = input::text(Path::new(&cfg_path), "the config").map_err(GateError::Io)?;
    let cfg = Config::parse(&text)?;
    let g = crate::explorer::generate(dir, &cfg, std::path::Path::new(&out))?;
    let lines = format!(
        "verified: {}\nrecords shown: {}\nfiles: {}",
        g.verified,
        g.shown,
        g.files.join(", ")
    );
    Ok((g.verified, lines))
}

/// The verification key built into this binary at compile time (`ENTROPA_GATE_LICENCE_PUBKEY`); `None` in a build that did not set it.
const EMBEDDED_PUBKEY: Option<&str> = option_env!("ENTROPA_GATE_LICENCE_PUBKEY");

fn licence_cmd(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    use crate::licence::{check, Policy, DEFAULT_TOLERANCE_SECS};
    if args.get(1).map(String::as_str) != Some("check") {
        let _ = writeln!(err, "usage: entropa-gate licence check --file FILE [--pubkey-file FILE] [--require ENTITLEMENT]");
        return 2;
    }
    let licence_usage = "usage: entropa-gate licence check --file FILE [--pubkey-file FILE] [--require ENTITLEMENT]";
    if opts::parse(
        &args[2..],
        &Spec {
            once: &["--file", "--pubkey-file", "--require"],
            many: &[],
            flags: &[],
        },
    )
    .is_none()
    {
        let _ = writeln!(err, "{licence_usage}");
        return 2;
    }
    let Some(file) = flag(args, "--file") else {
        let _ = writeln!(err, "licence: --file FILE is required");
        return 2;
    };
    let (key, source) = match flag(args, "--pubkey-file") {
        Some(p) => match input::text(Path::new(&p), "the public key file") {
            Ok(t) => (
                Some(t.trim().to_string()),
                "file (not the key built into this binary)",
            ),
            Err(e) => {
                let _ = writeln!(err, "licence: {e}");
                return 1;
            }
        },
        None => (EMBEDDED_PUBKEY.map(str::to_string), "build"),
    };
    let Some(key) = key.filter(|k| !k.is_empty()) else {
        let _ = writeln!(
            err,
            "licence: no verification key (this build has none embedded; pass --pubkey-file)"
        );
        return 1;
    };
    let bytes = match input::bytes(Path::new(&file), "the licence file") {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(err, "licence: {e}");
            return 1;
        }
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let policy = Policy {
        now,
        tolerance_secs: DEFAULT_TOLERANCE_SECS,
        require: flag(args, "--require"),
    };
    match check(&bytes, &key, &policy) {
        Ok(c) => {
            let _ = writeln!(
                out,
                "licence: OK\ncustomer: {}\nentitlements: {}\nvalid: {} to {} (unix seconds)\nbuild: {}\nclock tolerance: {} h\nkey source: {source}",
                c.customer_id,
                c.entitlements.join(", "),
                c.not_before,
                c.expiry,
                c.build_id,
                DEFAULT_TOLERANCE_SECS / 3600
            );
            0
        }
        Err(d) => {
            let _ = writeln!(err, "licence: refused ({})", d.as_str());
            1
        }
    }
}

/// `work <command> ...`: the work-record commands. Exit 0 ok, 1 refused or failed, 2 usage, 3 queued (the event waits in the outbox).
/// Errors are short codes and never echo the request or the token.
fn work_cmd(
    args: &[String],
    stdin: &mut dyn Read,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    use crate::work::{self, WorkError};
    let usage = |err: &mut dyn Write| {
        let _ = writeln!(err, "usage: entropa-gate work configure|revocations|record|replay|status|verify|export|directory|approve|request|node-id --dir DIR ...   (record and approve read one request on stdin)");
        2
    };
    let spec = match args.get(1).map(String::as_str) {
        Some("configure") => Spec {
            once: &["--dir", "--issuer", "--audience"],
            many: &["--subject"],
            flags: &["--replace"],
        },
        Some("revocations" | "directory") => Spec {
            once: &["--dir", "--file"],
            many: &[],
            flags: &[],
        },
        Some("record") => Spec {
            once: &["--dir", "--token"],
            many: &[],
            flags: &[],
        },
        Some("request") => Spec {
            once: &["--dir", "--id"],
            many: &[],
            flags: &[],
        },
        Some("replay" | "approve" | "status" | "node-id") => Spec {
            once: &["--dir"],
            many: &[],
            flags: &[],
        },
        Some("verify") => Spec {
            once: &["--dir", "--size", "--root", "--log-key"],
            many: &[],
            flags: &[],
        },
        Some("export") => Spec {
            once: &["--dir", "--out"],
            many: &[],
            flags: &[],
        },
        _ => return usage(err),
    };
    let Some(o) = opts::parse(&args[2..], &spec) else {
        return usage(err);
    };
    let Some(dir) = o.one("--dir").map(PathBuf::from) else {
        return usage(err);
    };
    let need = |k: &str| o.one(k).map(str::to_string);
    // a pinned log key that is not a fingerprint is a usage error, like any other malformed option
    let pin = need("--log-key");
    if pin.as_deref().is_some_and(|p| !is_fingerprint(p)) {
        return usage(err);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let read_stdin = |stdin: &mut dyn Read| -> Option<String> {
        let mut buf = Vec::new();
        let _ = stdin
            .take(work::MAX_WORK_REQUEST as u64 + 1)
            .read_to_end(&mut buf);
        String::from_utf8(buf).ok()
    };
    let work_err = |e: WorkError, err: &mut dyn Write| match e {
        WorkError::Refused(code) => {
            let _ = writeln!(err, "refused: {code}");
            if matches!(code, "revocation_stale" | "revocation_invalid") {
                let _ = writeln!(
                    err,
                    "set the newest list the issuer issued (also when it was set before): `work revocations` puts the list in force right, or says what is wrong"
                );
            }
            1
        }
        WorkError::Queued => {
            let _ = writeln!(err, "queued");
            3
        }
        WorkError::Io(m) => {
            let _ = writeln!(err, "{m}");
            1
        }
    };
    let result: Result<String, GateError> = match args[1].as_str() {
        "configure" => {
            let (Some(issuer), Some(audience)) = (need("--issuer"), need("--audience")) else {
                return usage(err);
            };
            let mut subjects = Vec::new();
            for s in o.all("--subject") {
                let Some((name, writer)) = s.split_once('=') else {
                    return usage(err);
                };
                if let Err(why) = work::writer_known(&dir, writer) {
                    let _ = writeln!(err, "subject: {why}");
                    return 1;
                }
                subjects.push((name, writer));
            }
            input::text(Path::new(&issuer), "the issuer key")
                .map_err(GateError::Io)
                .and_then(|k| {
                    let replace = o.flag("--replace");
                    work::configure_writers(&dir, k.trim(), &audience, &subjects, replace)
                })
                .map(|()| "configured".to_string())
        }
        "revocations" => {
            let Some(f) = need("--file") else {
                return usage(err);
            };
            input::bytes(Path::new(&f), "the revocation list")
                .map_err(GateError::Io)
                .and_then(|b| work::set_revocations(&dir, &b))
                .map(|()| "stored".to_string())
        }
        "directory" => {
            let Some(f) = need("--file") else {
                return usage(err);
            };
            work::set_directory_file(&dir, Path::new(&f)).map(|warnings| {
                for w in warnings {
                    let _ = writeln!(err, "warning: {w}");
                }
                "stored".to_string()
            })
        }
        "record" => {
            let Some(tok) = need("--token") else {
                return usage(err);
            };
            let token = match input::bytes(Path::new(&tok), "the token file") {
                Ok(b) => b,
                Err(e) => {
                    let _ = writeln!(err, "{e}");
                    return 1;
                }
            };
            let Some(req) = read_stdin(stdin) else {
                return work_err(WorkError::Refused("bad_event"), err);
            };
            match work::record_work(&dir, &token, &req, now) {
                Ok(r) => {
                    // recorded; but events may lie where no replay looks
                    if let Err(WorkError::Io(m)) = work::look_into_outbox(&dir) {
                        let _ = writeln!(err, "{m}");
                    }
                    Ok(format!(
                        r#"{{"index":{},"size":{},"root":"{}"}}"#,
                        r.index, r.size, r.root
                    ))
                }
                Err(e) => return work_err(e, err),
            }
        }
        "replay" => match work::replay_outbox(&dir, now) {
            Ok(n) => match work::look_into_outbox(&dir) {
                Ok(_) => Ok(format!("appended {n}")),
                Err(e) => {
                    if n > 0 {
                        let _ = writeln!(out, "appended {n}");
                    }
                    return work_err(e, err);
                }
            },
            Err(e) => return work_err(e, err),
        },
        "status" => {
            // what waits in the outbox and what was set aside; any entry set aside makes the status fail
            let st = match work::look_into_outbox(&dir) {
                Ok(st) => st,
                Err(e) => return work_err(e, err),
            };
            let _ = writeln!(out, "pending={} stuck={}", st.pending, st.stuck.len());
            for (name, reason) in &st.stuck {
                let _ = writeln!(out, "stuck {name} {reason}");
            }
            if st.unfinished > 0 {
                let _ = writeln!(out, "unfinished {}", st.unfinished);
            }
            return i32::from(!st.stuck.is_empty());
        }
        // the id an approval request for this node must name
        "node-id" => work::node_id(&dir),
        // what the approvals ledger holds for a request, before anybody signs an answer
        "request" => match need("--id") {
            None => crate::shown::open_requests(&dir, now),
            Some(id)
                if id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) =>
            {
                crate::shown::request(&dir, &id, now)
            }
            Some(_) => return usage(err),
        },
        "approve" => {
            let Some(ev) = read_stdin(stdin) else {
                return work_err(WorkError::Refused("bad_event"), err);
            };
            match work::record_approval(&dir, &ev, now) {
                // the event is recorded either way: terms that cannot be read back are left out, never made up
                Ok(i) => Ok(match work::approval_terms(&dir, i) {
                    Ok(terms) => format!("recorded index={i}\n{terms}"),
                    Err(_) => format!("recorded index={i}"),
                }),
                Err(e) => {
                    let unset = matches!(e, WorkError::Refused("not_configured"));
                    let code = work_err(e, err);
                    if let Some(why) = work::directory_problem(&dir).filter(|_| unset) {
                        let _ = writeln!(err, "no approvals directory in force: {why}");
                    }
                    return code;
                }
            }
        }
        "verify" => {
            let checked = match (need("--size"), need("--root")) {
                (None, None) => None,
                (Some(s), Some(r)) => match s.parse::<u64>() {
                    Ok(s) => Some((s, r)),
                    Err(_) => return usage(err),
                },
                _ => return usage(err),
            };
            // the pin is checked before anything is verified; the verdict line on the key comes last
            work_pinned(&dir, pin.as_deref()).and_then(|verdict| {
                match &checked {
                    None => work::verify_and_names(&dir, None),
                    Some((s, r)) => work::verify_and_names(&dir, Some((*s, r))),
                }
                .map(|ok| format!("{ok}\n{verdict}"))
            })
        }
        "export" => {
            let Some(to) = need("--out") else {
                return usage(err);
            };
            work::export_work(&dir, Path::new(&to)).map(|()| "exported".to_string())
        }
        _ => return usage(err),
    };
    match result {
        Ok(s) => {
            let _ = writeln!(out, "{s}");
            0
        }
        Err(e) => {
            let _ = writeln!(err, "{e}");
            1
        }
    }
}
