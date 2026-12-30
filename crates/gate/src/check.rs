//! INS2 slice 2b: `entropa-gate check --dir D [--anchor FILE]... [--require-anchor]` and `entropa-gate anchor export --dir D --out FILE [--signed]`.
//! `check` prints `verdict: <closed code>[ N]` and a counts line; it never prints record content. Exit codes: 0 ok_*, 1 any alarm, 2 usage, 3 an input file was refused (not a verdict).
use crate::keys;
use crate::opts::{self, Spec};
use entropa_core::anchor::{assess, Anchor, AnyCheckpoint, Verdict};
use entropa_core::transparency_log::decode_record;
use entropa_ledger::{
    read_raw_live, verify_any, Kind, LedgerError, LedgerKind, OwnerRules, OTHER_KEY_ID,
};
use entropa_witness::anchor_file::{
    decode_anchor_for, encode_anchor, AnchorFileError, MAX_ANCHOR_BYTES,
};
use entropa_witness::log_id_for;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const USAGE_CHECK: &str =
    "usage: entropa-gate check --dir DIR [--anchor FILE]... [--require-anchor]";
const USAGE_ANCHOR: &str = "usage: entropa-gate anchor export --dir DIR --out FILE [--signed]";

enum Loaded {
    /// Anchors that decoded and name this log.
    Anchors(Vec<Anchor>),
    /// The first refusal, as a fixed sentence.
    Refused(&'static str),
}

fn load_anchors(files: &[String], pubkey: &str) -> Loaded {
    let mut anchors = Vec::new();
    for f in files {
        let mut text = String::new();
        let read = entropa_core::key_read::open_regular(std::path::Path::new(f)).and_then(|h| {
            h.take(MAX_ANCHOR_BYTES as u64 + 1)
                .read_to_string(&mut text)
        });
        if read.is_err() {
            return Loaded::Refused("refused: an anchor file cannot be read");
        }
        match decode_anchor_for(&text, pubkey) {
            Ok(a) => anchors.push(a),
            Err(AnchorFileError::Limit(_)) => {
                return Loaded::Refused("refused: an anchor file is larger than 32 KiB")
            }
            Err(AnchorFileError::WrongLog) => {
                return Loaded::Refused("refused: an anchor file is for another log")
            }
            Err(AnchorFileError::Invalid(_)) => {
                return Loaded::Refused("refused: an anchor file is not a valid anchor")
            }
        }
    }
    Loaded::Anchors(anchors)
}

/// The result of reading and judging one ledger.
struct Judged {
    verdict: Verdict,
    records: usize,
    checkpoints: Vec<AnyCheckpoint>,
    /// The first record that is not a decision signed by this node, and why, where the verdict rests on it.
    not_ours: Option<String>,
    /// Whether all that is wrong is that the last record, a decision of this node, has no checkpoint yet.
    waits: bool,
}

const NO_CHECKPOINT_YET: &str = "the last record has no checkpoint yet, and everything before it is sound: a writer is still at it, or one was stopped there; run this again, and if it stays see docs/RUNBOOK-FAILURES.md";

/// Read the ledger of `dir` raw, judge it against `anchors`, and (only when the checkpoints and records agree) check each record's own signature and kind.
fn judge(
    dir: &Path,
    pubkey: &str,
    anchors: &[Anchor],
    require_anchor: bool,
) -> Result<Judged, String> {
    let mut not_ours: Option<String> = None;
    let mut at = 0u64;
    let mut rules = OwnerRules::new(Some(LedgerKind::Decisions));
    let raw = match read_raw_live(&dir.join("ledger"), &mut |bytes| {
        if not_ours.is_none() {
            not_ours = not_a_decision(bytes, pubkey, &mut rules)
                .map(|why| format!("record {at} (counted from 0): {why}"));
        }
        at += 1;
    }) {
        Ok(r) => r,
        Err(LedgerError::Corrupt(_) | LedgerError::Limit(_)) => {
            return Ok(Judged {
                verdict: Verdict::FormatError,
                records: 0,
                checkpoints: Vec::new(),
                not_ours: None,
                waits: false,
            });
        }
        Err(_) => return Err("the ledger files cannot be read".to_string()),
    };
    let mut verdict = assess(
        &raw.leaves,
        &raw.checkpoints,
        anchors,
        pubkey,
        require_anchor,
    );
    let waits = not_ours.is_none()
        && verdict == Verdict::CheckpointMismatch
        && raw.last_record_waits()
        && ((raw.checkpoints.is_empty() && anchors.is_empty())
            || raw.leaves.split_last().is_some_and(|(_, before)| {
                is_ok(&assess(
                    before,
                    &raw.checkpoints,
                    anchors,
                    pubkey,
                    require_anchor,
                ))
            }));
    // the reason is given only where it is what the verdict rests on
    if !is_ok(&verdict) {
        not_ours = None;
    } else if not_ours.is_some() {
        verdict = Verdict::SignatureInvalid;
    }
    Ok(Judged {
        verdict,
        records: raw.leaves.len(),
        checkpoints: raw.checkpoints,
        not_ours,
        waits,
    })
}

/// Why `record`, the next one of the ledger, is not a decision this node signed or an owner's record that fits there; `None` when it is.
fn not_a_decision(record: &[u8], pubkey: &str, rules: &mut OwnerRules) -> Option<&'static str> {
    let Ok((payload, label)) = decode_record(record) else {
        return Some("it does not decode");
    };
    let ev = match verify_any(&payload, pubkey) {
        Err(LedgerError::Verify(m)) if m == OTHER_KEY_ID => return Some(OTHER_KEY_ID),
        Err(LedgerError::Verify(_)) => return Some("its own signature is not of this node's key"),
        Err(_) => return Some("it does not decode"),
        Ok(ev) => ev,
    };
    if let Err(why) = rules.next(&ev) {
        return Some(why);
    }
    if !ev.fits(|k| k == Kind::PlatinumDecision) {
        return Some("it is not a decision");
    }
    (label.as_deref() != Some(ev.kind())).then_some("its label is not that of a decision")
}

/// The checkpoint versions present, oldest first, joined by `+` (`v1`, `v2`, `v1+v2`, `v2+v3`, ..); `none` when the ledger has no checkpoint.
fn format_name(cps: &[AnyCheckpoint]) -> String {
    let has = [
        ("v1", cps.iter().any(|c| matches!(c, AnyCheckpoint::V1(_)))),
        ("v2", cps.iter().any(|c| matches!(c, AnyCheckpoint::V2(_)))),
        ("v3", cps.iter().any(|c| matches!(c, AnyCheckpoint::V3(_)))),
    ];
    let names: Vec<&str> = has.iter().filter(|(_, h)| *h).map(|(n, _)| *n).collect();
    if names.is_empty() {
        "none".to_string()
    } else {
        names.join("+")
    }
}

fn verdict_line(v: &Verdict) -> String {
    match v {
        Verdict::OkAnchored(n) => format!("verdict: {} {n}", v.code()),
        other => format!("verdict: {}", other.code()),
    }
}

fn is_ok(v: &Verdict) -> bool {
    matches!(v, Verdict::OkAnchored(_) | Verdict::OkUnanchored)
}

fn pubkey_of(dir: &Path) -> Result<String, String> {
    keys::load(dir)
        .map(|p| p.pubkey_hex())
        .map_err(|e| e.to_string())
}

fn run_check(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let usage = |err: &mut dyn Write| {
        let _ = writeln!(err, "{USAGE_CHECK}");
        2
    };
    let spec = Spec {
        once: &["--dir"],
        many: &["--anchor"],
        flags: &["--require-anchor"],
    };
    let Some(o) = opts::parse(&args[1..], &spec) else {
        return usage(err);
    };
    let Some(dir) = o.one("--dir") else {
        return usage(err);
    };
    let files: Vec<String> = o.all("--anchor").into_iter().map(String::from).collect();
    let dir = PathBuf::from(dir);
    let require = o.flag("--require-anchor");
    let pubkey = match pubkey_of(&dir) {
        Ok(k) => k,
        Err(e) => {
            let _ = writeln!(err, "{e}");
            return 1;
        }
    };
    let anchors = match load_anchors(&files, &pubkey) {
        Loaded::Anchors(a) => a,
        Loaded::Refused(why) => {
            let _ = writeln!(err, "{why}");
            return 3;
        }
    };
    let j = match judge(&dir, &pubkey, &anchors, require) {
        Ok(j) => j,
        Err(e) => {
            let _ = writeln!(err, "{e}");
            return 1;
        }
    };
    let _ = writeln!(out, "{}", verdict_line(&j.verdict));
    let _ = writeln!(
        out,
        "records={} checkpoints={} anchors={} format={}",
        j.records,
        j.checkpoints.len(),
        anchors.len(),
        format_name(&j.checkpoints)
    );
    if let Some(why) = &j.not_ours {
        let _ = writeln!(err, "{why}");
    }
    if j.waits {
        let _ = writeln!(err, "{NO_CHECKPOINT_YET}");
    }
    if anchors.is_empty() && j.verdict == Verdict::OkUnanchored {
        let _ = writeln!(err, "warning: no anchor was given; nothing outside this machine was compared, so a ledger rewritten and signed again by the key holder would look the same (ok_unanchored)");
    }
    i32::from(!is_ok(&j.verdict))
}

/// Write `bytes` to a new file at `path` (never over an existing one). The name appears only with all of the content: the
/// bytes go to a working file beside it first, so a stopped write does not leave a cut file that blocks the next export.
/// A killed process can leave the working file (`.anchor-partial-..`).
fn write_new_whole(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    // in the same directory, under a name whose length does not depend on the name asked for
    let work = path.with_file_name(format!(".anchor-partial-{}-{nanos}", std::process::id()));
    write_new(&work, bytes)?;
    // a link, unlike a rename, refuses a name that is taken
    let linked = match std::fs::hard_link(&work, path) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => write_new(path, bytes),
        r => r,
    };
    let _ = std::fs::remove_file(&work);
    linked
}

/// Create the file at `path`, write and sync it; a file this call created and could not finish is removed.
fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    let r = f.write_all(bytes).and_then(|()| f.sync_all());
    if r.is_err() {
        let _ = std::fs::remove_file(path);
    }
    r
}

fn run_export(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let usage = |err: &mut dyn Write| {
        let _ = writeln!(err, "{USAGE_ANCHOR}");
        2
    };
    let spec = Spec {
        once: &["--dir", "--out"],
        many: &[],
        flags: &["--signed"],
    };
    let Some(o) = opts::parse(&args[2..], &spec) else {
        return usage(err);
    };
    let (Some(dir), Some(file)) = (o.one("--dir"), o.one("--out")) else {
        return usage(err);
    };
    let signed = o.flag("--signed");
    let dir = PathBuf::from(dir);
    let pubkey = match pubkey_of(&dir) {
        Ok(k) => k,
        Err(e) => {
            let _ = writeln!(err, "{e}");
            return 1;
        }
    };
    let j = match judge(&dir, &pubkey, &[], false) {
        Ok(j) => j,
        Err(e) => {
            let _ = writeln!(err, "{e}");
            return 1;
        }
    };
    if !is_ok(&j.verdict) {
        let _ = writeln!(
            err,
            "refused: the ledger does not verify ({}); nothing was written",
            j.verdict.code()
        );
        if let Some(why) = &j.not_ours {
            let _ = writeln!(err, "{why}");
        }
        if j.waits {
            let _ = writeln!(err, "{NO_CHECKPOINT_YET}");
        }
        return 1;
    }
    let Some(cp) = j.checkpoints.last() else {
        let _ = writeln!(err, "refused: the ledger has no checkpoint to export");
        return 1;
    };
    let (size, root, counter) = match cp {
        AnyCheckpoint::V1(c) => (c.size, c.root, None),
        AnyCheckpoint::V2(c) => (c.size, c.root, Some(c.counter)),
        AnyCheckpoint::V3(_) => {
            // this anchor format cannot name the ledger a v3 checkpoint signs; refused rather than written without it
            let _ = writeln!(
                err,
                "refused: the ledger has v3 checkpoints, which this version does not export as an anchor"
            );
            return 1;
        }
    };
    let anchor = Anchor {
        size,
        root,
        counter,
        signed: signed.then(|| cp.clone()),
    };
    let text = encode_anchor(&anchor, &log_id_for(&pubkey));
    let written = write_new_whole(Path::new(file), format!("{text}\n").as_bytes());
    if written.is_err() {
        let _ = writeln!(
            err,
            "refused: the anchor file was not written (it may already exist)"
        );
        return 1;
    }
    let _ = writeln!(
        out,
        "anchor written: size={size}{}",
        counter.map(|c| format!(" counter={c}")).unwrap_or_default()
    );
    0
}

/// Run `check` or `anchor`; returns the exit code.
pub fn run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    match (
        args.first().map(String::as_str),
        args.get(1).map(String::as_str),
    ) {
        (Some("check"), _) => run_check(args, out, err),
        (Some("anchor"), Some("export")) => run_export(args, out, err),
        _ => {
            let _ = writeln!(err, "{USAGE_ANCHOR}");
            2
        }
    }
}
