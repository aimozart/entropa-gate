//! The per-client static explorer: a small site (HTML, CSS, one JS file) generated from the client's own ledger and config. It makes no external
//! request, escapes every value, shows the result of the offline verifier computed AT GENERATION TIME (a tampered copy shows FAIL), and does not
//! verify anything in the browser. No wall clock is read: the same inputs give the same bytes.
use crate::config::Config;
use crate::{node, GateError, Res};
use entropa_core::transparency_log::decode_record;
use entropa_ledger::{
    decode_any, is_own_word, marked, plain_english, plain_v2, AnyEvent, BodyV2, EventV2,
    LedgerKind, LedgerStore, OwnerRules,
};
use std::fmt::Write as _;
use std::path::Path;

/// The marker file that says a directory is a previous output of this command.
pub const MARKER: &str = ".entropa-explorer";
const MAX_LOGO_BYTES: u64 = 100 * 1024;

/// What `generate` reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generated {
    /// The offline verifier accepted the ledger at generation time.
    pub verified: bool,
    /// Records on disk that were shown (0 when the ledger failed verification).
    pub shown: u64,
    /// File names written (relative to the output directory), sorted.
    pub files: Vec<String>,
}

fn io<T>(m: &str) -> Res<T> {
    Err(GateError::Io(m.to_string()))
}

/// Escape one value for HTML text or a double-quoted attribute. Bidirectional controls and NUL become U+FFFD.
pub fn escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            '`' => o.push_str("&#96;"),
            '\u{0}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200e}'
            | '\u{200f}' => o.push('\u{fffd}'),
            c => o.push(c),
        }
    }
    o
}

/// Unix seconds as `YYYY-MM-DD HH:MM:SS UTC` (civil date from days, no library).
pub(crate) fn utc(ts: u64) -> String {
    let (days, rem) = ((ts / 86400) as i64, ts % 86400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

const CSS: &str = ":root{--accent:ACCENT}\n\
body{font-family:system-ui,sans-serif;margin:0;color:#1b1b1b;background:#fafafa}\n\
header,main,footer{max-width:68rem;margin:0 auto;padding:1rem}\n\
header{display:flex;align-items:center;gap:1rem;border-bottom:4px solid var(--accent)}\n\
header img{height:3rem}\n\
h1{font-size:1.5rem;margin:0}\n\
.status{padding:1rem;border-radius:.4rem;margin:1rem 0;border:2px solid}\n\
.status-ok{background:#e8f5e9;border-color:#2e7d32}\n\
.status-fail{background:#ffebee;border-color:#b71c1c}\n\
.status strong{font-size:1.2rem}\n\
table{border-collapse:collapse;width:100%;font-size:.9rem}\n\
th,td{border-bottom:1px solid #ddd;padding:.35rem .5rem;text-align:left;vertical-align:top}\n\
th{background:#eee}\n\
code{word-break:break-all;font-size:.8rem}\n\
input{padding:.4rem;margin:.5rem 0;width:18rem;max-width:100%}\n\
[hidden]{display:none}\n";

const JS: &str = "(function () {\n\
  var f = document.getElementById('filter');\n\
  if (!f) { return; }\n\
  var rows = document.querySelectorAll('tr[data-label]');\n\
  f.addEventListener('input', function () {\n\
    var q = f.value.toLowerCase();\n\
    rows.forEach(function (r) { r.hidden = q !== '' && r.textContent.toLowerCase().indexOf(q) < 0; });\n\
  });\n\
})();\n";

fn write(out: &Path, name: &str, bytes: &[u8]) -> Res<()> {
    // written beside the name and renamed over it: a link already there is replaced, never written through
    entropa_ledger::durable::replace_durably(out, name, bytes)
        .map_err(|_| GateError::Io(format!("cannot write {name}")))
}

/// Generate the site into `out` (created if missing). Refuses a non-empty directory that is not a previous output of this command.
pub fn generate(dir: &Path, cfg: &Config, out: &Path) -> Res<Generated> {
    // logo first, so a bad logo changes nothing
    let logo = match &cfg.logo_file {
        None => None,
        Some(p) => {
            let path = Path::new(p);
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();
            if !matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "gif" | "svg") {
                return io("the logo must be a png, jpg, gif or svg file");
            }
            let refused = "the logo must be a file of at most 100 KiB";
            // opened once, and the limit is on what is read from it, whatever its size says
            let logo = entropa_core::key_read::open_regular(path).map_err(|e| {
                GateError::Io(match e.kind() {
                    std::io::ErrorKind::InvalidInput => refused.into(),
                    _ => "cannot read the logo file".into(),
                })
            })?;
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(
                &mut std::io::Read::take(logo, MAX_LOGO_BYTES + 1),
                &mut bytes,
            )
            .map_err(|_| GateError::Io("cannot read the logo file".into()))?;
            if bytes.len() as u64 > MAX_LOGO_BYTES {
                return io(refused);
            }
            if ext == "svg" {
                if let Err(what) = crate::svg_allow::check(&bytes) {
                    return io(&format!("the svg logo holds {what}. Only shapes, gradients and text are allowed in an svg logo: use a PNG, or a plain svg"));
                }
            }
            Some((format!("logo.{ext}"), bytes))
        }
    };
    if out.exists() {
        let empty = std::fs::read_dir(out)
            .map_err(|_| GateError::Io("cannot read the output directory".into()))?
            .next()
            .is_none();
        if !empty && !out.join(MARKER).exists() {
            return io("the output directory is not empty and is not an explorer output");
        }
    }
    // the offline verifier, at generation time: a tamper (Verify error) is shown, any other problem refuses
    // read only: the explorer answers while a writer holds the ledger, and never writes to it; the page shows the very records the
    // verdict is about
    let (verified, line, store) = match node::verified(dir) {
        Ok((l, Some(s))) if s.newer_records() => {
            let line = format!("{l} (newer records are being written)");
            (true, line, Some(s))
        }
        Ok((l, store)) => (true, l, store),
        Err(GateError::Verify(m)) => (false, m, None),
        Err(e) => return Err(e),
    };
    let mut rows = String::new();
    let mut cps = String::new();
    let mut shown = 0u64;
    let mut version_2 = false;
    if let Some(store) = store {
        // read whole first: a row also says whether a later record changes a name or word it holds
        let mut rules = OwnerRules::new(Some(LedgerKind::Decisions));
        let mut events = Vec::with_capacity(store.len());
        for i in 0..store.len() {
            let rec = store
                .record(i)
                .ok_or_else(|| GateError::Io("a record is missing".into()))?;
            let (payload, _) = decode_record(&rec)
                .map_err(|_| GateError::Verify("a record is undecodable".into()))?;
            let ev = decode_any(&payload)
                .map_err(|_| GateError::Verify("an event is undecodable".into()))?;
            rules
                .next(&ev)
                .map_err(|why| GateError::Verify(format!("record {i}: {why}")))?;
            version_2 |= matches!(ev, AnyEvent::V2(_));
            events.push(ev);
        }
        for (i, ev) in events.iter().enumerate() {
            shown += 1;
            let f = match ev {
                AnyEvent::V1(ev) => &ev.fields,
                AnyEvent::V2(ev) => {
                    rows.push_str(&row_v2(i, ev, &rules));
                    continue;
                }
            };
            // the page of a ledger with version 1 records only has no column for the owner
            let owner = if version_2 {
                "<td>not recorded (version 1)</td>"
            } else {
                ""
            };
            let _ = writeln!(
                rows,
                "<tr data-label=\"{l}\" data-decision=\"{d}\"><td>{i}</td><td>{t}</td><td>{l}</td><td>{d}</td><td>{r}</td><td><code>{h}</code></td><td><code>{k}</code></td>{owner}<td>{p}</td></tr>",
                l = escape(f.label.as_str()),
                d = escape(f.decision.as_str()),
                r = escape(f.reason.as_str()),
                t = escape(&utc(f.ts)),
                h = escape(&f.subject_hash),
                k = escape(&f.key_id),
                p = escape(&plain_english(f)),
            );
        }
        for (n, cp) in store.checkpoints().iter().enumerate() {
            let _ = writeln!(
                cps,
                "<tr><td>{n}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>",
                cp.size,
                escape(&utc(cp.timestamp)),
                escape(&hex_root(&cp.root))
            );
        }
    }
    let org = escape(&cfg.org_name);
    let mut h = String::new();
    h.push_str("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    h.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; img-src 'self'; style-src 'self'; script-src 'self'\">");
    h.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
    let _ = write!(h, "<title>{org} audit explorer</title><link rel=\"stylesheet\" href=\"style.css\"></head><body>\n<header>");
    if let Some((name, _)) = &logo {
        let _ = write!(h, "<img src=\"{}\" alt=\"{org} logo\">", escape(name));
    }
    let _ = write!(h, "<h1>{org}</h1></header>\n<main>\n");
    if verified {
        let _ = write!(
            h,
            "<section class=\"status status-ok\"><strong>OK</strong> <span>{}</span>",
            escape(&line)
        );
    } else {
        let _ = write!(
            h,
            "<section class=\"status status-fail\"><strong>FAIL</strong> <span>{}</span>",
            escape(&line)
        );
    }
    h.push_str("<p>This result was checked by the offline verifier when this page was generated; this page does not verify anything in your browser. A ledger that changes after generation is not reflected here.</p></section>\n");
    if verified {
        h.push_str("<h2>Records</h2><input type=\"text\" id=\"filter\" placeholder=\"filter records\" aria-label=\"filter records\">\n<table><thead><tr><th>#</th><th>Time</th><th>Label</th><th>Decision</th><th>Reason</th><th>Subject hash</th><th>Key id</th>");
        if version_2 {
            h.push_str("<th>Names</th>");
        }
        h.push_str("<th>Meaning</th></tr></thead><tbody>\n");
        h.push_str(&rows);
        h.push_str("</tbody></table>\n<h2>Checkpoints</h2><table><thead><tr><th>#</th><th>Records</th><th>Time</th><th>Merkle root</th></tr></thead><tbody>\n");
        h.push_str(&cps);
        h.push_str("</tbody></table>\n");
    } else {
        h.push_str("<p>The records of a ledger that failed verification are not shown.</p>\n");
    }
    if !cfg.tiers.is_empty() {
        h.push_str("<h2>Tiers</h2><ul>");
        for t in &cfg.tiers {
            let _ = write!(h, "<li>{}</li>", escape(t));
        }
        h.push_str("</ul>\n");
    }
    if !cfg.witnesses.is_empty() {
        h.push_str("<h2>Witnesses the client allows</h2><ul>");
        for w in &cfg.witnesses {
            let _ = write!(h, "<li><code>{}</code></li>", escape(w));
        }
        h.push_str("</ul>\n");
    }
    h.push_str("</main>\n<footer><p>Generated by entropa-gate. Tamper-evident, checked by the offline verifier; no claim is made about anything the ledger does not record.</p></footer>\n<script src=\"app.js\"></script></body></html>\n");

    std::fs::create_dir_all(out)
        .map_err(|_| GateError::Io("cannot create the output directory".into()))?;
    write(out, MARKER, b"entropa-gate explorer output\n")?;
    write(out, "index.html", h.as_bytes())?;
    write(
        out,
        "style.css",
        CSS.replace("ACCENT", &cfg.accent_color).as_bytes(),
    )?;
    write(out, "app.js", JS.as_bytes())?;
    let mut files = vec![
        "app.js".to_string(),
        "index.html".to_string(),
        "style.css".to_string(),
    ];
    if let Some((name, bytes)) = &logo {
        write(out, name, bytes)?;
        files.push(name.clone());
    }
    files.sort();
    Ok(Generated {
        verified,
        shown,
        files,
    })
}

/// The row of a version 2 record. What the key holder wrote in own words stands in one frame of its own, always with the same caption
/// and in quotes that cannot be typed into it.
fn row_v2(i: usize, ev: &EventV2, rules: &OwnerRules) -> String {
    let (label, decision, reason, subject) = match &ev.body {
        BodyV2::Decision(d) => (
            d.label.as_str(),
            d.decision.as_str(),
            d.reason.as_str(),
            d.subject_hash.as_str(),
        ),
        _ => (ev.kind(), "", "", ""),
    };
    let later = |changed| if changed { " (changed later)" } else { "" };
    let names = rules.names_at(i).map_or(String::new(), |(n, _)| {
        let [tenant, handle, mark] = rules.names_changed_after(i).map(later);
        format!(
            "tenant {}{tenant}, handle {}{handle}, {}{mark}; named by key {}, not checked",
            n.tenant.as_deref().unwrap_or("not set"),
            n.handle.as_deref().unwrap_or("not set"),
            marked(n.synthetic),
            ev.key_id,
        )
    });
    // an own word is named here also without a description: the sentence before it does not say whose word it is
    let mut own = String::new();
    for t in rules.own_texts(i, ev) {
        let text = match &t.text {
            Some(text) => format!("\u{201c}{}\u{201d}", escape(text)),
            None if is_own_word(&t.word) => "no description".into(),
            None => continue,
        };
        let _ = write!(
            own,
            "<br>{}: {text}{}",
            escape(&t.word),
            later(t.changed_later)
        );
    }
    if !own.is_empty() {
        own = format!(
            "<blockquote><small>the key holder's own words, not checked</small>{own}</blockquote>"
        );
    }
    format!(
        "<tr data-label=\"{l}\" data-decision=\"{d}\"><td>{i}</td><td>{t}</td><td>{l}</td><td>{d}</td><td>{r}</td><td><code>{h}</code></td><td><code>{k}</code></td><td>{n}</td><td>{p}{own}</td></tr>\n",
        l = escape(label),
        d = escape(decision),
        r = escape(reason),
        t = escape(&utc(ev.ts)),
        h = escape(subject),
        k = escape(&ev.key_id),
        n = escape(&names),
        p = escape(&plain_v2(ev)),
    )
}

fn hex_root(root: &[u8; 32]) -> String {
    root.iter().map(|b| format!("{b:02x}")).collect()
}
