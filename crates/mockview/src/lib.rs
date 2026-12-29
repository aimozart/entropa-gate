//! LS2 (a stage record (not published)): a STATIC explorer bundle from a mock evidence ledger. Nothing is written unless the ledger verifies and the mock marker is present.
use entropa_core::key_read::open_regular;
use entropa_core::merkle::leaf_hash;
use entropa_core::transparency_log::decode_record;
use entropa_ledger::{decode_event, plain_english, FileStore, Kind, LedgerStore, MemoryStore};
use serde_json::{json, Value};
use std::io::Read as _;
use std::path::Path;

/// The label every page and every JSON file carries.
pub const LABEL: &str = "mock data, real signed records";

/// Generator settings.
#[derive(Debug, Clone)]
pub struct Config {
    /// Records per JSON page.
    pub page_size: usize,
    /// Also write `ledger.tar` (the mock ledger's marker, records and checkpoints; never a key file).
    pub include_ledger: bool,
}
impl Default for Config {
    fn default() -> Self {
        Config {
            page_size: 200,
            include_ledger: false,
        }
    }
}

/// Why no bundle was written (closed list; never echoes ledger or file text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewError {
    /// The ledger failed offline verification.
    NotVerified(String),
    /// `MOCK-DATA.txt` is missing, too large, or its first line is not the label.
    NoMockMarker(String),
    /// The ledger has no records.
    Empty,
    /// A file operation failed.
    Io(String),
    /// A file is too large for the archive format (a ustar entry holds at most 8 GiB - 1 bytes).
    TooLarge(String),
}
impl std::fmt::Display for ViewError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ViewError {}

/// What `generate` wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Records rendered.
    pub records: usize,
    /// JSON pages written.
    pub pages: usize,
    /// Total bytes of every file written.
    pub bytes: u64,
    /// The signer's key id (16 hex).
    pub key_id: String,
}

const INDEX_HTML: &str = include_str!("../assets/index.html");
const STYLE_CSS: &str = include_str!("../assets/style.css");
const APP_JS: &str = include_str!("../assets/app.js");
const DASHBOARD_HTML: &str = include_str!("../assets/dashboard.html");
const DASHBOARD_JS: &str = include_str!("../assets/dashboard.js");
const MAX_MARKER_BYTES: usize = 4096;
/// How many days the dashboard lists; earlier days are kept as one total.
const MAX_DAYS: usize = 60;
const TAR_NAME: &str = "ledger.tar";
const TAR_HOW_TO: &str = "Download ledger.tar, extract it (tar -xf ledger.tar -C DIR), then run entropa-mockview verify DIR PUBLIC_KEY_HEX with the public key shown above.";
const VERIFY_COMMAND: &str = "entropa-mockview verify <DIR> <PUBLIC_KEY_HEX>";

const WHAT_IS_MOCK: [&str; 3] = [
    "The traffic: every decision comes from a seeded generator, not from a person or a customer.",
    "The signing key: a throwaway key made for this ledger directory, not a production key.",
    "Nothing here is production data or customer data.",
];
const WHAT_IS_REAL: [&str; 3] = [
    "The engine: the gate, the egress guard and change control ran for every decision.",
    "The signatures: every record and checkpoint is signed (ML-DSA-65) and was verified offline before this page was written.",
    "The ledger: an append-only Merkle log, the same code as the public node.",
];
const NOT_CLAIMED: &str =
    "This page does not verify anything in your browser. Run the command above on your own copy of the ledger.";

fn io(what: &str) -> ViewError {
    ViewError::Io(what.to_string())
}

/// JSON text that is safe inside any HTML context: the three markup characters can only occur inside strings, where an escape is the same value.
fn json_text(v: &Value) -> Result<String, ViewError> {
    let t = serde_json::to_string(v).map_err(|_| io("json"))?;
    Ok(t.replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026"))
}

fn marker_notes(b: &[u8]) -> Result<Vec<String>, ViewError> {
    let bad = |m: &str| ViewError::NoMockMarker(m.to_string());
    if b.len() > MAX_MARKER_BYTES {
        return Err(bad("MOCK-DATA.txt is too large"));
    }
    let t = std::str::from_utf8(b).map_err(|_| bad("MOCK-DATA.txt is not UTF-8"))?;
    let mut lines = t.lines();
    if lines.next() != Some(LABEL) {
        return Err(bad("the first line is not the label"));
    }
    Ok(lines
        .map(str::to_string)
        .filter(|l| !l.trim().is_empty())
        .collect())
}

/// A minimal deterministic ustar archive (mode 0644, owner 0, mtime 0) of the given (name, bytes) entries.
fn ustar(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, ViewError> {
    let mut out = Vec::new();
    for (name, data) in entries {
        let h = ustar_header(name, data.len() as u64)?;
        out.extend_from_slice(&h);
        out.extend_from_slice(data);
        out.extend(std::iter::repeat_n(0u8, (512 - data.len() % 512) % 512));
    }
    out.extend(std::iter::repeat_n(0u8, 1024));
    Ok(out)
}

fn key_id(pubkey_hex: &str) -> String {
    match hex::decode(pubkey_hex) {
        Ok(b) if !b.is_empty() => hex::encode(&blake3::hash(&b).as_bytes()[..8]),
        _ => String::new(),
    }
}

/// The UTC calendar day (`YYYY-MM-DD`) of a Unix timestamp in seconds. (DASH1 stub: not implemented.)
pub fn utc_day(ts: u64) -> String {
    // civil-from-days (proleptic Gregorian), days since 1970-01-01
    let z = i64::try_from(ts / 86_400).unwrap_or(0) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

fn head_of(
    cps: &[entropa_core::transparency_log::Checkpoint],
) -> Result<(usize, String), ViewError> {
    let h = cps.last().ok_or_else(|| io("no checkpoint"))?;
    Ok((h.size, hex::encode(h.root)))
}

/// Counts for the dashboard, computed from the already verified rows (closed codes only; the plain sentences are the ones of the record pages).
fn summarise(rows: &[Value], head: (usize, String)) -> Value {
    use std::collections::BTreeMap;
    let mut by: BTreeMap<&str, BTreeMap<String, u64>> = BTreeMap::new();
    for r in rows {
        for (name, field) in [
            ("by_decision", "decision"),
            ("by_kind", "kind"),
            ("by_reason", "reason"),
            ("by_control", "control"),
            ("by_label", "label"),
        ] {
            *by.entry(name)
                .or_default()
                .entry(r[field].as_str().unwrap_or("").to_string())
                .or_insert(0) += 1;
        }
        *by.entry("by_day")
            .or_default()
            .entry(utc_day(r["ts"].as_u64().unwrap_or(0)))
            .or_insert(0) += 1;
    }
    // only the latest MAX_DAYS days are listed; the rest is kept as one total so the numbers still add up
    let mut days = by.remove("by_day").unwrap_or_default();
    let mut earlier = (0u64, 0u64);
    while days.len() > MAX_DAYS {
        if let Some((_, c)) = days.pop_first() {
            earlier = (earlier.0 + 1, earlier.1 + c);
        }
    }
    let newest: Vec<Value> = rows
        .iter()
        .rev()
        .take(10)
        .map(|r| json!({"index": r["index"], "ts": r["ts"], "plain": r["plain"]}))
        .collect();
    let mut v = json!({"label": LABEL, "records": rows.len(), "head": {"size": head.0, "root": head.1}, "newest": newest});
    for (k, m) in by {
        v[k] = json!(m);
    }
    v["by_day"] = json!(days);
    v["earlier_days"] = json!({"days": earlier.0, "records": earlier.1});
    v
}

/// The bytes of a mock ledger directory, each file read once: the marker, the records, the checkpoints and the witnesses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LedgerBytes {
    /// `MOCK-DATA.txt`.
    pub marker: Vec<u8>,
    /// `evidence-ledger/records.log`.
    pub records: Vec<u8>,
    /// `evidence-ledger/checkpoints.log`.
    pub checkpoints: Vec<u8>,
    /// `evidence-ledger/witnesses.log` (empty when missing).
    pub witnesses: Vec<u8>,
}

/// The files of a bundle: each name (relative to the output directory) with its bytes.
pub type Files = Vec<(String, Vec<u8>)>;

/// Read the files of `ledger_dir` that `render` needs, each once (a missing witnesses file is empty). The marker is refused here
/// when missing or over its size limit, and the ledger when its directory is missing, so nothing larger is read than is needed.
pub fn read_ledger(ledger_dir: &Path) -> Result<LedgerBytes, ViewError> {
    let bad = |m: &str| ViewError::NoMockMarker(m.to_string());
    let mut f = open_regular(&ledger_dir.join("MOCK-DATA.txt"))
        .map_err(|_| bad("MOCK-DATA.txt is missing"))?;
    let mut marker = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(&mut f, MAX_MARKER_BYTES as u64 + 1),
        &mut marker,
    )
    .map_err(|_| bad("MOCK-DATA.txt is missing"))?;
    if marker.len() > MAX_MARKER_BYTES {
        return Err(bad("MOCK-DATA.txt is too large"));
    }
    let sub = ledger_dir.join("evidence-ledger");
    let unopened = || ViewError::NotVerified("the ledger does not open".into());
    // refuses what is not a ledger folder, a link that leads nowhere, and anything but a regular file where a file goes
    if !matches!(FileStore::is_there(&sub), Ok(true)) {
        return Err(unopened());
    }
    let read = |f: &str| {
        let mut bytes = Vec::new();
        match open_regular(&sub.join(f)).and_then(|mut f| f.read_to_end(&mut bytes)) {
            Ok(_) => Ok(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(_) => Err(unopened()),
        }
    };
    Ok(LedgerBytes {
        marker,
        records: read("records.log")?,
        checkpoints: read("checkpoints.log")?,
        witnesses: read("witnesses.log")?,
    })
}

/// Verify `bytes` under `pubkey_hex`, check the mock marker in them, and return every file of the bundle with its name, built
/// from those bytes only (no file is read or written here).
pub fn render(
    bytes: &LedgerBytes,
    pubkey_hex: &str,
    cfg: &Config,
) -> Result<(Files, Report), ViewError> {
    let notes = marker_notes(&bytes.marker)?;
    let store =
        MemoryStore::from_ledger_bytes(&bytes.records, &bytes.checkpoints, &bytes.witnesses, None)
            .map_err(|_| ViewError::NotVerified("the ledger does not open".into()))?;
    entropa_nodecore::verify_store(&store, Kind::is_evidence, pubkey_hex)
        .map_err(|e| ViewError::NotVerified(e.to_string()))?;
    let n = store.len();
    if n == 0 {
        return Err(ViewError::Empty);
    }
    let size = cfg.page_size.max(1);
    let cps = store.checkpoints();
    let mut rows = Vec::with_capacity(n);
    for i in 0..n {
        let rec = store.record(i).ok_or_else(|| io("record missing"))?;
        let (payload, _) = decode_record(&rec).map_err(|_| io("undecodable record"))?;
        let ev = decode_event(&payload).map_err(|_| io("undecodable event"))?;
        let f = &ev.fields;
        let e = f
            .evidence
            .as_ref()
            .ok_or_else(|| io("not an evidence record"))?;
        let cp = cps
            .iter()
            .find(|c| c.size > i)
            .ok_or_else(|| io("no checkpoint covers a record"))?;
        rows.push(json!({
            "index": i, "ts": f.ts, "plain": plain_english(f), "kind": f.kind.as_str(), "label": f.label.as_str(),
            "decision": f.decision.as_str(), "reason": f.reason.as_str(), "control": e.control.as_str(),
            "total": e.total, "passed": e.passed, "flagged": e.flagged,
            "subject_hash": f.subject_hash, "leaf_hash": hex::encode(leaf_hash(&rec)), "key_id": f.key_id,
            "checkpoint_size": cp.size, "checkpoint_root": hex::encode(cp.root),
        }));
    }
    let summary = summarise(&rows, head_of(&cps)?);
    // the optional ledger copy: ONLY the marker, the records and the checkpoints, the very bytes verified above
    let tar = if cfg.include_ledger {
        Some(ustar(&[
            ("MOCK-DATA.txt", &bytes.marker),
            ("evidence-ledger/checkpoints.log", &bytes.checkpoints),
            ("evidence-ledger/records.log", &bytes.records),
        ])?)
    } else {
        None
    };
    let pages = n.div_ceil(size);
    let head = cps.last().ok_or_else(|| io("no checkpoint"))?;
    let mut meta = json!({
        "label": LABEL, "what_is_mock": WHAT_IS_MOCK, "what_is_real": WHAT_IS_REAL, "notes": notes,
        "records": n, "page_size": size, "pages": pages, "key_id": key_id(pubkey_hex), "pubkey": pubkey_hex,
        "verify_command": VERIFY_COMMAND, "not_claimed": NOT_CLAIMED,
        "checkpoint_head": {"size": head.size, "root": hex::encode(head.root)},
    });
    if let Some(t) = &tar {
        meta["ledger_tar"] = json!({"file": TAR_NAME, "bytes": t.len(), "blake3": blake3::hash(t).to_hex().to_string(), "how_to": TAR_HOW_TO});
    }
    let mut out: Vec<(String, Vec<u8>)> = vec![
        ("dashboard.html".into(), DASHBOARD_HTML.as_bytes().to_vec()),
        ("dashboard.js".into(), DASHBOARD_JS.as_bytes().to_vec()),
        (
            "data/summary.json".into(),
            json_text(&summary)?.into_bytes(),
        ),
        ("index.html".into(), INDEX_HTML.as_bytes().to_vec()),
        ("style.css".into(), STYLE_CSS.as_bytes().to_vec()),
        ("app.js".into(), APP_JS.as_bytes().to_vec()),
        ("data/meta.json".into(), json_text(&meta)?.into_bytes()),
    ];
    if let Some(t) = tar {
        out.push((TAR_NAME.into(), t));
    }
    for (k, chunk) in rows.chunks(size).enumerate() {
        let page = json!({"label": LABEL, "page": k + 1, "pages": pages, "records": chunk});
        out.push((
            format!("data/page-{:04}.json", k + 1),
            json_text(&page)?.into_bytes(),
        ));
    }
    let bytes_out = out.iter().map(|(_, b)| b.len() as u64).sum();
    Ok((
        out,
        Report {
            records: n,
            pages,
            bytes: bytes_out,
            key_id: key_id(pubkey_hex),
        },
    ))
}

/// The largest entry a ustar header can describe: 11 octal digits.
const USTAR_MAX_SIZE: u64 = (1 << 33) - 1;

/// The 512-byte ustar header (mode 0644, owner 0, mtime 0) of an entry of `size` bytes named `name`: a name over 100 bytes is
/// refused, and a size over 8 GiB - 1 bytes is refused as too large (it would not fit the size field).
pub fn ustar_header(name: &str, size: u64) -> Result<[u8; 512], ViewError> {
    if name.len() > 100 {
        return Err(io("tar name too long"));
    }
    if size > USTAR_MAX_SIZE {
        return Err(ViewError::TooLarge(
            "a ledger file is larger than a tar entry can hold".into(),
        ));
    }
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    let put = |h: &mut [u8; 512], at: usize, text: &str| {
        h[at..at + text.len()].copy_from_slice(text.as_bytes())
    };
    put(&mut h, 100, "0000644\0");
    put(&mut h, 108, "0000000\0");
    put(&mut h, 116, "0000000\0");
    put(&mut h, 124, &format!("{size:011o}\0"));
    put(&mut h, 136, "00000000000\0");
    h[148..156].copy_from_slice(b"        ");
    h[156] = b'0';
    put(&mut h, 257, "ustar\0");
    put(&mut h, 263, "00");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    put(&mut h, 148, &format!("{sum:06o}\0 "));
    Ok(h)
}

/// Verify the evidence ledger of `ledger_dir` under `pubkey_hex`, check the mock marker, and write the static bundle into `out_dir`.
pub fn generate(
    ledger_dir: &Path,
    pubkey_hex: &str,
    out_dir: &Path,
    cfg: &Config,
) -> Result<Report, ViewError> {
    // one read of the ledger: everything written below is built from these bytes, and only after they verified
    let bytes = read_ledger(ledger_dir)?;
    let (out, report) = render(&bytes, pubkey_hex, cfg)?;
    let data = out_dir.join("data");
    // before anything is written: a link where the directory goes would put the pages somewhere else
    if std::fs::symlink_metadata(&data).is_ok_and(|m| !m.is_dir()) {
        return Err(io("data in the output directory is a link or a file"));
    }
    std::fs::create_dir_all(&data).map_err(|_| io("cannot create the output directory"))?;
    for (name, b) in &out {
        // written beside the name and renamed over it: a link already there is replaced, never written through
        let (dir, file) = match name.strip_prefix("data/") {
            Some(file) => (data.as_path(), file),
            None => (out_dir, name.as_str()),
        };
        entropa_ledger::durable::replace_durably(dir, file, b)
            .map_err(|_| io("cannot write a file"))?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::ustar;

    #[test]
    fn u1_names_up_to_100_bytes_are_accepted_and_101_refused() {
        assert!(ustar(&[(&"a".repeat(100), b"x")]).is_ok());
        assert!(ustar(&[(&"a".repeat(101), b"x")]).is_err());
    }

    #[test]
    fn u2_every_data_size_pads_to_a_whole_block_and_the_system_tar_reads_it_back() {
        for n in [0usize, 1, 511, 512, 513, 1024, 1500] {
            let data = vec![b'z'; n];
            let t = ustar(&[("one.bin", &data), ("two.bin", b"second")]).unwrap();
            assert_eq!(t.len() % 512, 0, "size {n}");
            // header + data blocks for both entries + the 1024-byte end marker
            assert_eq!(
                t.len(),
                512 + n.div_ceil(512) * 512 + 512 + 512 + 1024,
                "size {n}"
            );
            let dir = std::env::temp_dir().join(format!("ustar-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let f = dir.join("a.tar");
            std::fs::write(&f, &t).unwrap();
            let o = std::process::Command::new("tar")
                .arg("-xf")
                .arg(&f)
                .arg("-C")
                .arg(&dir)
                .output()
                .unwrap();
            assert!(
                o.status.success(),
                "size {n}: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            assert_eq!(
                std::fs::read(dir.join("one.bin")).unwrap(),
                data,
                "size {n}"
            );
            assert_eq!(std::fs::read(dir.join("two.bin")).unwrap(), b"second");
        }
    }
}
