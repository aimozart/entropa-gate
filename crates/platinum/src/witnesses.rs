//! The node's witness client. After new checkpoints exist it sends the latest one, with a consistency proof from the
//! last checkpoint that witness accepted, to each configured witness, and keeps the signed statements it gets back.
//! Best effort: a witness being down is reported to the caller and never affects the ledger.

use crate::Res;
use entropa_core::merkle::{consistency_proof, leaf_hash};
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

fn load_state(p: &Path) -> BTreeMap<String, Kept> {
    let v: Value = std::fs::read_to_string(p)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(Value::Null);
    v.as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(k, e)| {
                    Some((
                        k.clone(),
                        (
                            e["pubkey"].as_str()?.to_string(),
                            e["size"].as_u64()? as usize,
                            e["root"].as_str().map(str::to_string),
                        ),
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn save_state(p: &Path, s: &BTreeMap<String, Kept>) -> Res<()> {
    let v: Value = s
        .iter()
        .map(|(k, (pk, n, root))| match root {
            Some(r) => (k.clone(), json!({"pubkey": pk, "size": n, "root": r})),
            None => (k.clone(), json!({"pubkey": pk, "size": n})),
        })
        .collect::<serde_json::Map<_, _>>()
        .into();
    std::fs::write(p, v.to_string()).map_err(|_| "cannot save the witness state".to_string())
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
    state: BTreeMap<String, Kept>,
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
    if !ledger.is_dir() {
        return Ok(None);
    }
    let store =
        FileStore::open_read_only(ledger).map_err(|_| "cannot read the ledger".to_string())?;
    let leaves: Vec<_> = (0..store.len())
        .filter_map(|i| store.record(i))
        .map(|r| leaf_hash(&r))
        .collect();
    let Some(cp) = store.checkpoints().last().cloned() else {
        return Ok(None);
    };
    Ok(Some(SyncPlan {
        urls: urls.to_vec(),
        leaves,
        cp,
        state: load_state(&ledger.join("witness-state.json")),
    }))
}

/// Ask each witness of the plan (network only; nothing is written). One result per URL: `Ok(None)` when that witness has
/// this checkpoint already.
pub fn ask_witnesses(plan: &SyncPlan) -> Vec<Res<Option<WitnessReply>>> {
    let (leaves, cp) = (&plan.leaves, &plan.cp);
    plan.urls
        .iter()
        .map(|url| -> Res<Option<WitnessReply>> {
            let base = url.trim_end_matches('/');
            let (pubkey, done) = match plan.state.get(base) {
                Some((pk, n, _)) => (pk.clone(), *n),
                None => {
                    let pk = client().get(format!("{base}/v1/pubkey")).send().map_err(|_| "witness unreachable".to_string())?.text().map_err(|_| "witness reply".to_string())?;
                    (pk.trim().to_string(), 0)
                }
            };
            if done == cp.size {
                return Ok(None);
            }
            if cp.size > leaves.len() || done > cp.size {
                return Err("witness state does not fit this ledger".to_string());
            }
            let proof: Vec<String> = if done == 0 { vec![] } else { consistency_proof(&leaves[..cp.size], done).ok_or_else(|| "cannot build the proof".to_string())?.iter().map(hex::encode).collect() };
            let body = json!({"v":1,"log_id":log_id_for(&cp.proposer_pubkey),"checkpoint":{"root":hex::encode(cp.root),"size":cp.size,"timestamp":cp.timestamp,"proposer_pubkey":cp.proposer_pubkey,"signature":cp.signature},"consistency":proof});
            let resp = client().post(format!("{base}/v1/cosign")).header("Content-Type", "application/json").body(body.to_string()).send().map_err(|_| "witness unreachable".to_string())?;
            let status = resp.status();
            let text = resp.text().map_err(|_| "witness reply".to_string())?;
            if !status.is_success() {
                return Err(format!("witness refused (HTTP {})", status.as_u16()));
            }
            let st = verify_statement(&text, &pubkey).map_err(|_| "witness statement does not verify".to_string())?;
            // signed by the right key is not enough: it must be for the checkpoint sent (log, size and root)
            if st.fields.log_id != log_id_for(&cp.proposer_pubkey)
                || st.fields.size != cp.size as u64
                || st.fields.root != hex::encode(cp.root)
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

/// Keep `replies` in the ledger at `ledger` (the live one, or a copy): each statement is appended to the kept statements
/// and its witness's state is set to it, but a witness's state never moves backwards (the state is read again here, so a
/// reply asked for outside the writer is judged against what was kept meanwhile): a reply for a smaller size than kept is
/// stale and dropped; the same size and root is kept already (nothing appended); the same size with another root is the
/// witness contradicting itself, refused and logged ("witness equivocation"); a reply under another key than the one kept
/// is refused. One result per reply.
pub fn write_back(ledger: &Path, replies: &[WitnessReply]) -> Vec<Res<()>> {
    let state_path = ledger.join("witness-state.json");
    let stmts_path = ledger.join("witness-statements.jsonl");
    let mut state = load_state(&state_path);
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
                    return Ok(());
                }
            }
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&stmts_path)
                .map_err(|_| "cannot save the statement".to_string())?;
            writeln!(f, "{}", r.statement).map_err(|_| "cannot save the statement".to_string())?;
            state.insert(
                r.base.clone(),
                (r.pubkey.clone(), r.size, Some(r.root.clone())),
            );
            save_state(&state_path, &state)
        })
        .collect()
}

/// The kept statements of the ledger in `dir/sub`, newest last, each with the witness key that signed it.
pub fn kept_statements(dir: &Path, sub: &str) -> Vec<Value> {
    let p = dir.join(sub).join("witness-statements.jsonl");
    let text = std::fs::read_to_string(p).unwrap_or_default();
    let mut v: Vec<Value> = text
        .lines()
        .filter_map(|l| {
            let st: Value = serde_json::from_str(l).ok()?;
            Some(json!({"witness_pubkey": st["witness_pubkey"], "size": st["size"], "root": st["root"], "witness_time": st["witness_time"], "previous_size": st["previous_size"], "statement": l}))
        })
        .collect();
    let n = v.len();
    if n > 200 {
        v.drain(..n - 200);
    }
    v
}
