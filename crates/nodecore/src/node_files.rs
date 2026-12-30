//! What a node keeps in its directory, for the programs that make one: a new key never goes beside what is left of another node.
use std::path::Path;

/// What a node keeps in its directory, the key files of both programs too.
const FILES: [&str; 15] = [
    "platinum.key",
    "decisions.key",
    "evidence.key",
    "council.key",
    "ledger",
    "work",
    "approvals",
    "outbox",
    "node.pub",
    "work-trust.json",
    "work-revocations.bin",
    "work-revocations.newest",
    "approvals-directory.json",
    "evidence-ledger",
    "council-ledger",
];
/// The key files of a node of `entropa-platinum` that has a key for each ledger, not the one shared `platinum.key`.
const EACH_LEDGER: [&str; 3] = ["decisions.key", "evidence.key", "council.key"];
/// What shows a node in the subfolder `node`, where a backup is restored to.
const BELOW: [&str; 6] = [
    "node/ledger",
    "node/work",
    "node/platinum.key",
    "node/decisions.key",
    "node/evidence.key",
    "node/council.key",
];

/// Whether something lies at `p`. An empty directory is nothing (a mount point made before the first start), and so is one with only
/// the directory `lost+found` in it (a freshly formatted disk); what cannot be looked at is something.
fn there(p: &Path) -> bool {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    match p.symlink_metadata() {
        Err(e) => !matches!(e.kind(), NotFound | NotADirectory),
        Ok(m) if m.is_dir() => std::fs::read_dir(p).map_or(true, |mut d| {
            d.any(|e| {
                !e.is_ok_and(|e| {
                    e.file_name() == "lost+found" && e.file_type().is_ok_and(|t| t.is_dir())
                })
            })
        }),
        Ok(_) => true,
    }
}

/// What to say where files of a node lie without a key file: in `dir`, or in its subfolder `node`; or where `dir` cannot be looked
/// into. `None` where no node is in sight. The caller has looked for its own key files in `dir` before.
pub fn node_without_key(dir: &Path) -> Option<&'static str> {
    let any = |names: &[&str]| names.iter().any(|n| there(&dir.join(n)));
    // a directory that is there and whose names cannot be read, or not be looked at
    let closed =
        |d: &Path| d.is_dir() && (d.read_dir().is_err() || d.join(".").metadata().is_err());
    if closed(dir) {
        Some("the directory cannot be looked into: its mode or its owner keeps this user out")
    } else if closed(&dir.join("node")) || any(&BELOW) {
        Some("no key file here, but there is a node in the subfolder `node` (a restored backup lies there): name that folder")
    } else if any(&EACH_LEDGER) && !there(&dir.join("platinum.key")) {
        Some("files of a node are here: a node of entropa-platinum with a key for each ledger (decisions.key, evidence.key, council.key), which entropa-gate does not read; use entropa-platinum for it; if it had a shared platinum.key too, put that one back")
    } else if any(&FILES) {
        Some("no key file, but files of a node are here: put the node's own key file back, or restore a backup")
    } else {
        None
    }
}

/// The key file names a node directory can hold: each ledger's own and the legacy shared one.
const KEY_FILE_NAMES: [&str; 4] = [
    "decisions.key",
    "evidence.key",
    "council.key",
    "platinum.key",
];

/// The key file a name of the exact form `.<key file>.tmp-<digits>-<digits>` (the durable writer's temporary name) belongs to.
fn temporary_copy_of(name: &str) -> Option<&'static str> {
    let rest = name.strip_prefix('.')?;
    KEY_FILE_NAMES.iter().copied().find(|k| {
        rest.strip_prefix(k)
            .and_then(|r| r.strip_prefix(".tmp-"))
            .and_then(|r| r.split_once('-'))
            .is_some_and(|(a, b)| {
                [a, b]
                    .iter()
                    .all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()))
            })
    })
}

/// Look in the node directory `dir` (not below it) for copies of a key file that a crash left under the writer's temporary
/// name (`.<key file>.tmp-<pid>-<n>`, between linking the new key to its name and removing the temporary one). A copy that is a
/// regular file on the same device and inode as the key file it names is removed (the directory is synced after); every
/// other name of that pattern is left as it is (a link is never followed; another file may be the only copy of a key) and
/// reported. One line per name, sorted by name; nothing else is read or touched. Run only by the commands that write keys.
///
/// The comparison and the removal go by name, one after the other. They do not hold against somebody who exchanges names in the
/// directory at that moment: whoever can do that owns the directory and can remove the files anyway.
#[cfg(unix)]
pub fn sweep_key_copies(dir: &Path) -> Vec<String> {
    use std::os::unix::fs::MetadataExt;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<(String, &'static str)> = entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter_map(|n| temporary_copy_of(&n).map(|k| (n, k)))
        .collect();
    names.sort();
    let mut lines = Vec::new();
    let mut removed = false;
    for (name, key) in names {
        let Ok(copy) = std::fs::symlink_metadata(dir.join(&name)) else {
            continue;
        };
        if !copy.file_type().is_file() {
            lines.push(format!("left {name}: not a regular file"));
            continue;
        }
        let same = std::fs::symlink_metadata(dir.join(key)).is_ok_and(|k| {
            k.file_type().is_file() && k.dev() == copy.dev() && k.ino() == copy.ino()
        });
        if !same {
            lines.push(format!("left {name}: not the same file as {key}"));
        } else if std::fs::remove_file(dir.join(&name)).is_ok() {
            removed = true;
            lines.push(format!("removed {name}: a leftover copy of {key}"));
        } else {
            lines.push(format!("left {name}: it could not be removed"));
        }
    }
    if removed {
        let _ = entropa_ledger::durable::sync_dir(dir);
    }
    lines
}

/// Other platforms: no inode to compare, so nothing is removed or reported.
#[cfg(not(unix))]
pub fn sweep_key_copies(_dir: &Path) -> Vec<String> {
    Vec::new()
}
