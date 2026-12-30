//! The node's witness client. After new checkpoints exist it sends the latest one, with a consistency proof from the
//! last checkpoint that witness accepted, to each configured witness, and keeps the signed statements it gets back.
//! Best effort: a witness being down is reported to the caller and never affects the ledger.

use crate::Res;
use entropa_core::anchor::AnyCheckpoint;
use entropa_core::merkle::{consistency_proof, leaf_hash, root as merkle_root};
use entropa_ledger::{FileStore, LedgerStore};
use entropa_witness::{log_id_for, verify_statement};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(10);

fn client() -> reqwest::blocking::Client {
    reqwest::blocking::Client::builder()
        .timeout(TIMEOUT)
        .build()
        .unwrap_or_default()
}

/// What one witness accepted last: its key, the size, and the root (absent in state kept by older versions).
type Kept = (String, usize, Option<String>);

/// The closed text when the kept witness state exists but cannot be read.
const STATE_UNREADABLE: &str = "the kept witness state cannot be read";

/// Read the kept witness state. A missing file is an empty state (a new ledger); a file that exists but cannot be read, is not a
/// JSON object of entries, or has an entry that is not an object with a text `pubkey`, a non-negative whole `size` and, when
/// present, a text `root` is refused: the state is the witnesses' memory against rollback, so it is never taken as empty.
/// Fields this version does not know are ignored.
fn load_state(p: &Path) -> Res<BTreeMap<String, Kept>> {
    let text = match std::fs::read_to_string(p) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(_) => return Err(STATE_UNREADABLE.to_string()),
    };
    let v: Value = serde_json::from_str(&text).map_err(|_| STATE_UNREADABLE.to_string())?;
    let m = v.as_object().ok_or_else(|| STATE_UNREADABLE.to_string())?;
    m.iter()
        .map(|(k, e)| {
            let e = e.as_object()?;
            let pubkey = e.get("pubkey")?.as_str()?.to_string();
            let size = usize::try_from(e.get("size")?.as_u64()?).ok()?;
            let root = match e.get("root") {
                None => None,
                Some(r) => Some(r.as_str()?.to_string()),
            };
            Some((k.clone(), (pubkey, size, root)))
        })
        .collect::<Option<BTreeMap<_, _>>>()
        .ok_or_else(|| STATE_UNREADABLE.to_string())
}

/// The text of the state file.
fn state_text(s: &BTreeMap<String, Kept>) -> String {
    let v: Value = s
        .iter()
        .map(|(k, (pk, n, root))| match root {
            Some(r) => (k.clone(), json!({"pubkey": pk, "size": n, "root": r})),
            None => (k.clone(), json!({"pubkey": pk, "size": n})),
        })
        .collect::<serde_json::Map<_, _>>()
        .into();
    v.to_string()
}

fn save_state(p: &Path, s: &BTreeMap<String, Kept>) -> Res<()> {
    // replaced whole (temporary name, synced, renamed, directory synced): a crash never leaves a cut state
    let (Some(dir), Some(name)) = (p.parent(), p.file_name().and_then(|n| n.to_str())) else {
        return Err("cannot save the witness state".to_string());
    };
    entropa_ledger::durable::replace_durably(dir, name, state_text(s).as_bytes())
        .map_err(|_| "cannot save the witness state".to_string())
}

/// Send the latest checkpoint of the ledger in `dir/sub` to every witness in `urls`. One result per URL.
pub fn sync_witnesses(dir: &Path, sub: &str, urls: &[String]) -> Vec<Res<()>> {
    let ledger = dir.join(sub);
    let asked = match plan_sync(&ledger, urls) {
        Ok(Some(plan)) => ask_witnesses(&plan),
        Ok(None) => return urls.iter().map(|_| Ok(())).collect(),
        Err(e) => return urls.iter().map(|_| Err(e.clone())).collect(),
    };
    let replies: Vec<WitnessReply> = asked
        .iter()
        .filter_map(|r| r.as_ref().ok()?.clone())
        .collect();
    let mut written = write_back(&ledger, &replies).into_iter();
    asked
        .into_iter()
        .map(|r| match r {
            Ok(Some(_)) => written.next().unwrap_or(Ok(())),
            Ok(None) => Ok(()),
            Err(e) => Err(e),
        })
        .collect()
}

/// What a sync sends, read from one ledger directory (the live ledger, or a copy of it): the latest checkpoint, the leaf
/// hashes it covers, and what each witness accepted before.
pub struct SyncPlan {
    urls: Vec<String>,
    leaves: Vec<[u8; 32]>,
    cp: entropa_core::transparency_log::Checkpoint,
    /// The newest checkpoint in its own version, as it was signed.
    signed: AnyCheckpoint,
    state: BTreeMap<String, Kept>,
}

impl SyncPlan {
    /// How many records the checkpoint covers that is sent.
    pub(crate) fn size(&self) -> usize {
        self.cp.size
    }
}

/// A verified statement from one witness for the checkpoint sent, not yet kept.
#[derive(Clone, Debug)]
pub struct WitnessReply {
    /// The witness's base URL (no trailing slash).
    pub base: String,
    /// The witness key it was verified under.
    pub pubkey: String,
    /// The checkpoint size it covers.
    pub size: usize,
    /// The checkpoint root it covers, lowercase hex.
    pub root: String,
    /// The statement as the witness sent it (trimmed).
    pub statement: String,
}

/// Read what a sync of the ledger at `ledger` sends: `None` when the ledger has no checkpoint yet. It only reads (the
/// ledger read-only, with no writer lock, and the kept witness state); nothing is written, and a last line cut off by a
/// crash is refused, not repaired.
pub fn plan_sync(ledger: &Path, urls: &[String]) -> Res<Option<SyncPlan>> {
    let Some(store) =
        FileStore::open_if_there(ledger).map_err(|_| "cannot read the ledger".to_string())?
    else {
        return Ok(None);
    };
    let leaves: Vec<_> = (0..store.len())
        .filter_map(|i| store.record(i))
        .map(|r| leaf_hash(&r))
        .collect();
    let (Some(cp), Some(signed)) = (
        store.checkpoints().last().cloned(),
        store.any_checkpoints().last().cloned(),
    ) else {
        return Ok(None);
    };
    Ok(Some(SyncPlan {
        urls: urls.to_vec(),
        leaves,
        cp,
        signed,
        state: load_state(&ledger.join("witness-state.json"))?,
    }))
}

/// Ask each witness of the plan (network only; nothing is written). One result per URL: `Ok(None)` when that witness has
/// this checkpoint already, of the same size and root. When the root kept from that witness is not the one these records have at that
/// size, the witness is asked all the same, so that it keeps the contradiction too, and the result is an error that says so.
pub fn ask_witnesses(plan: &SyncPlan) -> Vec<Res<Option<WitnessReply>>> {
    let (leaves, cp) = (&plan.leaves, &plan.cp);
    plan.urls
        .iter()
        .map(|url| -> Res<Option<WitnessReply>> {
            let base = url.trim_end_matches('/');
            let mut kept_root = None;
            let (pubkey, done) = match plan.state.get(base) {
                Some((pk, n, root)) => {
                    kept_root = root.as_ref();
                    (pk.clone(), *n)
                }
                None => {
                    let pk = client()
                        .get(format!("{base}/v1/pubkey"))
                        .send()
                        .map_err(|_| "witness unreachable".to_string())?
                        .text()
                        .map_err(|_| "witness reply".to_string())?;
                    (pk.trim().to_string(), 0)
                }
            };
            if cp.size > leaves.len() || done > cp.size {
                return Err("witness state does not fit this ledger".to_string());
            }
            let here = merkle_root(&leaves[..done]).map(hex::encode);
            let other_root = done > 0 && kept_root.is_some_and(|k| Some(k) != here.as_ref());
            // a size kept without a root (by an early version) cannot say that nothing is new
            if done == cp.size && !other_root && (kept_root.is_some() || done == 0) {
                return Ok(None);
            }
            let proof: Vec<String> = if done == 0 || done == cp.size {
                vec![]
            } else {
                consistency_proof(&leaves[..cp.size], done)
                    .ok_or_else(|| "cannot build the proof".to_string())?
                    .iter()
                    .map(hex::encode)
                    .collect()
            };
            let body = request_body(&plan.signed, cp, &proof);
            let resp = client()
                .post(format!("{base}/v1/cosign"))
                .header("Content-Type", "application/json")
                .body(body.to_string())
                .send()
                .map_err(|_| "witness unreachable".to_string());
            if other_root {
                return Err(another_root(&pubkey, done as u64));
            }
            let resp = resp?;
            let status = resp.status();
            let text = resp.text().map_err(|_| "witness reply".to_string())?;
            if !status.is_success() {
                return Err(format!("witness refused (HTTP {})", status.as_u16()));
            }
            let st = verify_statement(&text, &pubkey)
                .map_err(|_| "witness statement does not verify".to_string())?;
            // signed by the right key is not enough: it must be for the checkpoint sent (log, size and root)
            // a v3 checkpoint is answered with a statement that names its ledger; any other with one that names none
            let ledger_ok = match &plan.signed {
                AnyCheckpoint::V3(c) => st
                    .ledger
                    .as_ref()
                    .is_some_and(|l| l.ledger_id == hex::encode(c.log_id) && l.role == c.role),
                _ => st.ledger.is_none(),
            };
            if st.fields.log_id != log_id_for(&cp.proposer_pubkey)
                || st.fields.size != cp.size as u64
                || st.fields.root != hex::encode(cp.root)
                || !ledger_ok
            {
                return Err("witness statement is not for the checkpoint sent".to_string());
            }
            Ok(Some(WitnessReply {
                base: base.to_string(),
                pubkey,
                size: cp.size,
                root: hex::encode(cp.root),
                statement: text.trim().to_string(),
            }))
        })
        .collect()
}

/// What is said of a ledger whose root at `size` is not the one the witness with key `pubkey` signed.
fn another_root(pubkey: &str, size: u64) -> String {
    let id = pubkey.get(..16).unwrap_or(pubkey);
    format!(
        "the witness {id} signed another root for {size} records than this ledger has: these are not the records it saw \
         (docs/RUNBOOK-FAILURES.md, \"alarm witness\")"
    )
}

/// The cosign request for the newest checkpoint: version 1 (byte for byte as before) for a v1 checkpoint, version 2 carrying
/// the checkpoint in its own version (the key set of its line) for a v2 or v3 one.
fn request_body(
    signed: &AnyCheckpoint,
    cp: &entropa_core::transparency_log::Checkpoint,
    proof: &[String],
) -> serde_json::Value {
    let log_id = log_id_for(&cp.proposer_pubkey);
    match signed {
        AnyCheckpoint::V1(_) => {
            json!({"v":1,"log_id":log_id,"checkpoint":{"root":hex::encode(cp.root),"size":cp.size,"timestamp":cp.timestamp,"proposer_pubkey":cp.proposer_pubkey,"signature":cp.signature},"consistency":proof})
        }
        AnyCheckpoint::V2(c) => {
            json!({"v":2,"log_id":log_id,"checkpoint":serde_json::to_value(c).unwrap_or_default(),"consistency":proof})
        }
        AnyCheckpoint::V3(c) => {
            json!({"v":2,"log_id":log_id,"checkpoint":serde_json::to_value(c).unwrap_or_default(),"consistency":proof})
        }
    }
}

/// Keep `replies` in the ledger at `ledger` (the live one, or a copy): each statement is appended to the kept statements
/// and its witness's state is set to it, but a witness's state never moves backwards (the state is read again here, so a
/// reply asked for outside the writer is judged against what was kept meanwhile): a reply for a smaller size than kept is
/// stale and dropped; the same size and root is kept already (nothing appended; a root the state had not is set); the same size with another root is the
/// witness contradicting itself, refused and logged ("witness equivocation"); a reply under another key than the one kept
/// is refused. One result per reply.
pub fn write_back(ledger: &Path, replies: &[WitnessReply]) -> Vec<Res<()>> {
    let state_path = ledger.join("witness-state.json");
    let stmts_path = ledger.join(STATEMENTS_FILE);
    let mut state = match load_state(&state_path) {
        Ok(s) => s,
        Err(e) => return replies.iter().map(|_| Err(e.clone())).collect(),
    };
    replies
        .iter()
        .map(|r| -> Res<()> {
            use std::io::Write;
            if let Some((pk, size, root)) = state.get(&r.base) {
                if *pk != r.pubkey {
                    return Err("witness key changed: reply refused".to_string());
                }
                if r.size < *size {
                    eprintln!(
                        "stale witness reply: {} size {} (kept {size})",
                        r.base, r.size
                    );
                    return Err("stale witness reply".to_string());
                }
                if r.size == *size {
                    if root.as_ref().is_some_and(|k| *k != r.root) {
                        eprintln!("witness equivocation: {} size {}", r.base, r.size);
                        return Err(format!("witness equivocation at size {}", r.size));
                    }
                    if root.is_some() {
                        return Ok(());
                    }
                    // kept by an early version without its root: the witness has now said it, for these records
                    state.insert(
                        r.base.clone(),
                        (r.pubkey.clone(), r.size, Some(r.root.clone())),
                    );
                    return save_state(&state_path, &state);
                }
            }
            // the line is synced, and a new statements file has its name made durable, before the state moves on
            let (mut f, was_empty) = entropa_ledger::durable::open_append(&stmts_path)
                .map_err(|_| "cannot save the statement".to_string())?;
            // a line cut off by a crash or a full disk is closed first, so it does not swallow this one
            let start = if !was_empty
                && cut_off(&stmts_path).map_err(|_| "cannot save the statement".to_string())?
            {
                "\n"
            } else {
                ""
            };
            writeln!(f, "{start}{}", r.statement)
                .map_err(|_| "cannot save the statement".to_string())?;
            entropa_ledger::durable::finish_append(&stmts_path, &f, was_empty)
                .map_err(|_| "cannot save the statement".to_string())?;
            state.insert(
                r.base.clone(),
                (r.pubkey.clone(), r.size, Some(r.root.clone())),
            );
            save_state(&state_path, &state)
        })
        .collect()
}

/// True when the file at `p`, which is not empty, does not end with a newline.
fn cut_off(p: &Path) -> std::io::Result<bool> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(p)?;
    f.seek(SeekFrom::End(-1))?;
    let mut last = [0u8; 1];
    f.read_exact(&mut last)?;
    Ok(last != *b"\n")
}

/// Where a ledger keeps the witness statements, one line each.
pub(crate) const STATEMENTS_FILE: &str = "witness-statements.jsonl";

/// The most statements an export shows.
const MAX_SHOWN: usize = 200;
/// The most signatures an export checks on lines that name this log and another root than it has. No honest file holds one. With more
/// such lines there is no export: one of those left could be a true statement against the ledger.
const MAX_CHECKED: usize = 200;

/// What a ledger's statements file holds.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Statements {
    /// The newest statements (at most 200), newest last, each with the witness key that signed it.
    pub shown: Vec<Value>,
    /// How many older ones are left out.
    pub older: usize,
    /// Lines that are not statements.
    pub skipped: usize,
    /// The last line has no line end and is not a statement: what a crash or a full disk leaves.
    pub last_line_cut: bool,
}

impl Statements {
    /// Keeps the newest ones for showing and counts the rest.
    pub(crate) fn newest(mut self) -> Statements {
        self.older = self.shown.len().saturating_sub(MAX_SHOWN);
        self.shown.drain(..self.older);
        self
    }

    /// Holds every statement against the root the ledger in `store`, signed with the key `pubkey`, has at the statement's size. One
    /// about this ledger, rightly signed, with another root is an error. A line with another root that is not rightly signed, or is
    /// about another ledger, proves nothing: how many there are is returned. How many are about more records than there are is said on
    /// stderr. Lines about this ledger that are left after [`MAX_CHECKED`] signatures are an error: nobody has looked whether one is true.
    /// `ledger` is the ledger's folder: the error says so when the key that signed is not one the witness state there holds.
    pub(crate) fn hold_against(
        &self,
        store: &FileStore,
        ledger: &Path,
        pubkey: &str,
    ) -> Res<usize> {
        let mut roots: BTreeMap<u64, String> = store
            .checkpoints()
            .iter()
            .map(|c| (c.size as u64, hex::encode(c.root)))
            .collect();
        let signed = store.any_checkpoints();
        let last = signed.last();
        let mut leaves = Vec::new();
        let (mut not_for_this, mut ahead, mut checked, mut left_out) = (0, 0, 0, 0);
        for s in &self.shown {
            let (Some(size), Some(root)) = (s["size"].as_u64(), s["root"].as_str()) else {
                continue;
            };
            let n = usize::try_from(size).unwrap_or(usize::MAX);
            if n == 0 {
                continue;
            }
            if n > store.len() {
                ahead += 1;
                continue;
            }
            // the program writes a checkpoint over every size; another size is worked out from the records
            let here = roots.entry(size).or_insert_with(|| {
                if leaves.is_empty() {
                    leaves = (0..store.len())
                        .filter_map(|i| store.record(i))
                        .map(|r| leaf_hash(&r))
                        .collect();
                }
                leaves
                    .get(..n)
                    .and_then(merkle_root)
                    .map(hex::encode)
                    .unwrap_or_default()
            });
            if here == root {
                continue;
            }
            let key = s["witness_pubkey"].as_str().unwrap_or_default();
            let line = s["statement"].as_str().unwrap_or_default();
            // what a line says about itself is enough to know that it is about another log, whoever signed it
            let names_this = serde_json::from_str::<Value>(line)
                .is_ok_and(|l| l["log_id"].as_str() == Some(log_id_for(pubkey).as_str()));
            if names_this && checked == MAX_CHECKED {
                left_out += 1;
                continue;
            }
            checked += usize::from(names_this);
            let about_this = names_this
                && verify_statement(line, key).is_ok_and(|st| {
                    st.fields.log_id == log_id_for(pubkey)
                        && match last {
                            Some(AnyCheckpoint::V3(c)) => st.ledger.as_ref().is_some_and(|l| {
                                l.ledger_id == hex::encode(c.log_id) && l.role == c.role
                            }),
                            _ => st.ledger.is_none(),
                        }
                });
            if about_this {
                let kept = load_state(&ledger.join("witness-state.json"))?;
                if kept.values().any(|(k, _, _)| k == key) {
                    return Err(another_root(key, size));
                }
                let id = key.get(..16).unwrap_or(key);
                return Err(format!(
                    "a line in {STATEMENTS_FILE} for {size} records names another root than this ledger has, and it is signed with \
                     {id}, not the key of a witness this node kept (witness-state.json): somebody who can write to the folder may have \
                     added it (docs/RUNBOOK-FAILURES.md, \"alarm witness\")"
                ));
            }
            not_for_this += 1;
        }
        if ahead > 0 {
            eprintln!(
                "{ahead} witness statement(s) are about more records than the {} of this ledger: if a kept witness signed one, records are \
                 missing (docs/RUNBOOK-FAILURES.md, \"alarm witness\")",
                store.len()
            );
        }
        if left_out > 0 {
            return Err(format!(
                "{left_out} line(s) in {STATEMENTS_FILE} name this ledger with another root than it has and were not checked: the \
                 {MAX_CHECKED} such lines before them have no right signature, so somebody added them, and one of those left may be a true \
                 statement against this ledger. Keep a copy of the file, then look at them (docs/RUNBOOK-FAILURES.md, \"alarm witness\")"
            ));
        }
        Ok(not_for_this)
    }
}

/// The kept statements of the ledger in `dir/sub`. A missing file is none; a file that cannot be read or is not text is refused, so
/// that damage is never taken for a ledger without witnesses.
pub fn read_statements(dir: &Path, sub: &str) -> Res<Statements> {
    read_all_statements(dir, sub).map(Statements::newest)
}

/// [`read_statements`] with every statement still in `shown`.
pub(crate) fn read_all_statements(dir: &Path, sub: &str) -> Res<Statements> {
    let text = match std::fs::read_to_string(dir.join(sub).join(STATEMENTS_FILE)) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Statements::default()),
        Err(_) => {
            return Err(format!(
                "the kept witness statements ({STATEMENTS_FILE}) cannot be read"
            ))
        }
    };
    let mut r = Statements::default();
    for line in text.split_inclusive('\n') {
        let l = line.trim_end_matches(['\n', '\r']);
        match shown(l) {
            Some(v) => r.shown.push(v),
            None if line.ends_with('\n') => r.skipped += 1,
            None => r.last_line_cut = true,
        }
    }
    Ok(r)
}

/// One line as an export shows it; none when it does not name its witness, size and root.
fn shown(l: &str) -> Option<Value> {
    let st: Value = serde_json::from_str(l).ok()?;
    let (key, size, root) = (&st["witness_pubkey"], &st["size"], &st["root"]);
    if !key.is_string() || !size.is_u64() || !root.is_string() {
        return None;
    }
    Some(
        json!({"witness_pubkey": key, "size": size, "root": root, "witness_time": st["witness_time"], "previous_size": st["previous_size"], "statement": l}),
    )
}

/// For the fuzz target and the test over its seeds: no other build has it. Whether the state in `p` is accepted; then it is written
/// back as the node writes it and must read as the same again.
#[cfg(any(test, fuzzing))]
#[doc(hidden)]
#[allow(clippy::expect_used)]
pub fn fuzz_load_state(p: &Path) -> bool {
    let Ok(state) = load_state(p) else {
        return false;
    };
    std::fs::write(p, state_text(&state)).expect("written");
    assert_eq!(load_state(p), Ok(state));
    true
}

#[cfg(test)]
mod fuzz_seeds {
    #[test]
    fn every_seed_is_accepted() {
        let seeds = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/seeds/witness_state");
        let p = std::env::temp_dir().join(format!("witness-state-seeds-{}", std::process::id()));
        let mut n = 0;
        for e in std::fs::read_dir(seeds).unwrap() {
            let seed = e.unwrap().path();
            std::fs::copy(&seed, &p).unwrap();
            assert!(super::fuzz_load_state(&p), "{}", seed.display());
            n += 1;
        }
        assert!(n >= 2, "only {n} seeds");
    }
}
