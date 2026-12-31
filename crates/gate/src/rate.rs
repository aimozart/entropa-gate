//! How often a token may record: `rate_cap` calls in any 60 seconds by this node's own clock, counted in one small file of the node
//! (`work-rate.json`), so that the count holds across processes. The time an event states does not enter it.
use crate::work::{held_lock, read_owned_file, NoLock, WorkError};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

const FILE: &str = "work-rate.json";
const LOCK: &str = ".work-rate.lock";
const WINDOW_SECS: u64 = 60;
/// How long a call waits for the count of another one, which is a small read and write.
const WAITS: Duration = Duration::from_secs(2);
/// The largest count read, and the most tokens in it: more is refused, never forgotten.
const MAX_FILE: u64 = 16 * 1024 * 1024;
const MAX_TOKENS: usize = 10_000;

/// Second of this node's clock -> calls in it, for each token id.
type Calls = BTreeMap<String, BTreeMap<u64, u64>>;

fn unreadable(why: &str) -> WorkError {
    WorkError::Io(format!(
        "{FILE} cannot be read ({why}), so it is not known how often the token was used and nothing was recorded: look at the file; moved \
         away, the count starts at zero (docs/RUNBOOK-FAILURES.md)"
    ))
}

fn unwritable() -> String {
    format!(
        "{FILE} (the count of each token's calls) cannot be written, so nothing was recorded: the node's folder must be writable \
         for its owner"
    )
}

fn read(dir: &Path) -> Result<Calls, WorkError> {
    let bytes = match read_owned_file(dir, &dir.join(FILE), Some(MAX_FILE), || {}) {
        Ok(b) => b,
        // a new or restored node has none
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Calls::new()),
        Err(e) => return Err(unreadable(&e.kind().to_string())),
    };
    parse(&bytes).ok_or_else(|| unreadable("it does not have the form this program writes"))
}

/// `{"calls":{TOKEN_ID:[[SECOND,CALLS],...]},"v":1}`, exactly.
fn parse(bytes: &[u8]) -> Option<Calls> {
    let v = entropa_witness::strict_json::from_str(std::str::from_utf8(bytes).ok()?).ok()?;
    let o = v.as_object()?;
    if o.len() != 2 || o.get("v")?.as_u64()? != 1 {
        return None;
    }
    let mut calls = Calls::new();
    for (id, times) in o.get("calls")?.as_object()? {
        let mut of = BTreeMap::new();
        for pair in times.as_array()? {
            let [at, n] = pair.as_array()?.as_slice() else {
                return None;
            };
            of.insert(at.as_u64()?, n.as_u64()?);
        }
        calls.insert(id.clone(), of);
    }
    Some(calls)
}

fn text(calls: &Calls) -> String {
    let of: Map<String, Value> = calls
        .iter()
        .map(|(id, times)| (id.clone(), json!(times.iter().collect::<Vec<_>>())))
        .collect();
    json!({"v": 1, "calls": of}).to_string()
}

/// Counts this call of `token_id` at `now`, or refuses it (`rate_cap`) when `cap` calls were made in the 60 seconds up to now. A call that is
/// refused is not counted. What was counted stays counted, whatever becomes of the event.
pub fn admit(dir: &Path, token_id: &str, cap: u64, now: u64) -> Result<(), WorkError> {
    let _held = held_lock(dir, LOCK, WAITS).map_err(|no| {
        WorkError::Io(match no {
            NoLock::Busy => format!(
                "another process has held {LOCK} for {} s, so nothing was recorded: try again; if it stays so, that process is stopped or stuck",
                WAITS.as_secs()
            ),
            NoLock::Failed => unwritable(),
        })
    })?;
    let mut calls = read(dir)?;
    for times in calls.values_mut() {
        // a time ahead of the clock (it was set back) counts as now, so it holds a caller for one window at most
        let ahead: u64 = times
            .split_off(&(now.saturating_add(1)))
            .values()
            .fold(0, |a, n| a.saturating_add(*n));
        if ahead > 0 {
            let at_now = times.entry(now).or_insert(0);
            *at_now = at_now.saturating_add(ahead);
        }
        times.retain(|at, _| now - at < WINDOW_SECS);
    }
    calls.retain(|_, times| !times.is_empty());
    let used = calls.get(token_id).map_or(0, |times| {
        times.values().fold(0u64, |a, n| a.saturating_add(*n))
    });
    let taken = used < cap && (calls.contains_key(token_id) || calls.len() < MAX_TOKENS);
    if taken {
        *calls
            .entry(token_id.into())
            .or_default()
            .entry(now)
            .or_insert(0) += 1;
    }
    // written also when it is refused: a time ahead of the clock is then counted from now on
    write(dir, &text(&calls))?;
    if taken {
        Ok(())
    } else {
        Err(WorkError::Refused("rate_cap"))
    }
}

/// Replaces the file whole. The new text goes to one fixed name first, under the lock, so a stop leaves no more than that file behind.
fn write(dir: &Path, text: &str) -> Result<(), WorkError> {
    use std::io::Write;
    let fail = || WorkError::Io(unwritable());
    let new = dir.join(format!(".{FILE}.new"));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    // never through a link somebody left at that name
    if std::fs::symlink_metadata(&new).is_ok_and(|m| !m.file_type().is_file()) {
        return Err(fail());
    }
    let mut f = o.open(&new).map_err(|_| fail())?;
    f.write_all(text.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|_| fail())?;
    drop(f);
    std::fs::rename(&new, dir.join(FILE)).map_err(|_| fail())?;
    entropa_ledger::durable::sync_dir(dir).map_err(|_| fail())
}
