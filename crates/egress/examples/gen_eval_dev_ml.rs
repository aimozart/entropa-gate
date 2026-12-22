//! Writes the dev set `eval_dev_ml`: clean multi-line and multi-paragraph messages (400 bytes to 8 KB: prose, lists, code blocks,
//! emails, meeting notes, Markdown tables) and the same kind of messages with one encoded or disguised credential at the start, the
//! middle or the end. Seeded and deterministic: the same seed writes the same bytes. All text is synthetic; the credentials are made up
//! for this set. The set is open (a dev set), never sealed. Run: `cargo run -p entropa-egress --example gen_eval_dev_ml`.
#![allow(clippy::print_stdout, clippy::unwrap_used, clippy::expect_used)]
use base64::Engine;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::Path;

const SEED: u64 = 20_261_222;
const CLEAN_PER_SHAPE: usize = 100;
const SECRETS: usize = 120;
const MIN_BYTES: f64 = 400.0;
const MAX_BYTES: f64 = 8192.0;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn pick<'a>(&mut self, v: &[&'a str]) -> &'a str {
        v[(self.next() % v.len() as u64) as usize]
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

const SUBJECTS: &[&str] = &[
    "The team",
    "Our group",
    "The new process",
    "The review board",
    "The draft plan",
    "This quarter's budget",
    "The support desk",
    "The release",
    "The training course",
    "The office move",
    "The supplier",
    "The pilot project",
    "The survey",
    "The handbook",
];
const VERBS: &[&str] = &[
    "needs a second look before",
    "should be ready by",
    "was discussed again at",
    "will be shared after",
    "depends on the outcome of",
    "was moved to",
    "can wait until",
    "has to be signed off before",
    "was agreed during",
    "is on track for",
];
const OBJECTS: &[&str] = &[
    "the end of the month",
    "next week's meeting",
    "the planning session",
    "the quarterly review",
    "the holiday break",
    "the board meeting",
    "the next release",
    "the workshop on Thursday",
    "the budget round",
    "the open day",
];
const TAILS: &[&str] = &[
    "Please add your comments to the shared notes.",
    "Let me know if anything is missing.",
    "We can talk it through on Monday.",
    "Thanks to everyone who helped with this.",
    "The details are in the attached summary.",
    "I will send a short update tomorrow.",
    "Nothing else has changed since last time.",
    "A well-known issue came up again, and we fixed it the same way.",
    "It is a state-of-the-art setup, but the old one still works.",
    "We should keep the follow-up short and to the point.",
];
const ROLES: &[&str] = &[
    "Project lead",
    "Office manager",
    "Team coordinator",
    "Support analyst",
    "Course organiser",
    "Operations",
];
const ITEMS: &[&str] = &[
    "Book the meeting room",
    "Update the schedule",
    "Collect the feedback forms",
    "Check the printer order",
    "Send the agenda",
    "Review the slides",
    "Confirm the catering",
    "Archive last year's files",
    "Test the new projector",
    "Write the summary",
];
const CODE_RUST: &[&str] = &[
    "fn total(items: &[u32]) -> u32 {",
    "    items.iter().sum()",
    "}",
    "",
    "fn main() {",
    "    let v = vec![1, 2, 3];",
    "    println!(\"{}\", total(&v));",
    "}",
];
const CODE_PY: &[&str] = &[
    "def average(values):",
    "    if not values:",
    "        return 0",
    "    return sum(values) / len(values)",
    "",
    "print(average([3, 4, 5]))",
];
const CODE_SH: &[&str] = &[
    "set -eu",
    "for f in *.txt; do",
    "  wc -l \"$f\"",
    "done",
    "echo done",
];
const CODE_JSON: &[&str] = &[
    "{",
    "  \"name\": \"report\",",
    "  \"retries\": 3,",
    "  \"timeout_seconds\": 30,",
    "  \"verbose\": false",
    "}",
];

fn sentence(r: &mut Rng) -> String {
    format!(
        "{} {} {}.",
        r.pick(SUBJECTS),
        r.pick(VERBS),
        r.pick(OBJECTS)
    )
}
fn paragraph(r: &mut Rng) -> String {
    let n = 2 + r.below(4) as usize;
    let mut s: Vec<String> = (0..n).map(|_| sentence(r)).collect();
    s.push(r.pick(TAILS).to_string());
    s.join(" ")
}
fn date(r: &mut Rng) -> String {
    format!("2026-{:02}-{:02}", 1 + r.below(12), 1 + r.below(28))
}

/// One unit of a message of the given shape; units are added until the target size is reached.
fn unit(shape: &str, r: &mut Rng, i: usize) -> String {
    match shape {
        "prose" => paragraph(r),
        "list" => {
            let n = 3 + r.below(5) as usize;
            let numbered = r.below(2) == 0;
            let lines: Vec<String> = (0..n)
                .map(|k| {
                    if numbered {
                        format!("{}. {} by {}.", k + 1, r.pick(ITEMS), date(r))
                    } else {
                        format!("- {} ({}).", r.pick(ITEMS), r.pick(OBJECTS))
                    }
                })
                .collect();
            format!("{}\n{}", sentence(r), lines.join("\n"))
        }
        "code" => {
            let (lang, body) = match r.below(4) {
                0 => ("rust", CODE_RUST),
                1 => ("python", CODE_PY),
                2 => ("sh", CODE_SH),
                _ => ("json", CODE_JSON),
            };
            format!("{}\n```{lang}\n{}\n```", sentence(r), body.join("\n"))
        }
        "email" => {
            if i == 0 {
                format!("Hello all,\n\n{}", paragraph(r))
            } else if r.below(3) == 0 {
                format!("> {}\n> {}", sentence(r), sentence(r))
            } else {
                paragraph(r)
            }
        }
        "notes" => format!(
            "{} at {:02}:{:02}\n- {}\n- {}\n- Next: {}",
            date(r),
            8 + r.below(10),
            r.below(4) * 15,
            sentence(r),
            sentence(r),
            r.pick(ITEMS)
        ),
        _ => {
            // a Markdown table
            let n = 3 + r.below(5) as usize;
            let rows: Vec<String> = (0..n)
                .map(|_| format!("| {} | {} | {} |", r.pick(ITEMS), date(r), r.pick(ROLES)))
                .collect();
            format!(
                "{}\n\n| Task | Due | Owner |\n|---|---|---|\n{}",
                sentence(r),
                rows.join("\n")
            )
        }
    }
}

fn message(shape: &str, r: &mut Rng, target: usize) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut len = 0;
    let mut i = 0;
    while len < target {
        let u = unit(shape, r, i);
        len += u.len() + 2;
        parts.push(u);
        i += 1;
    }
    let mut m = parts.join("\n\n");
    if shape == "email" {
        m.push_str(&format!("\n\nBest regards,\n{}", r.pick(ROLES)));
    }
    m
}

fn target(k: usize, n: usize) -> usize {
    // sizes spread evenly on a log scale from MIN_BYTES to MAX_BYTES
    let t = (k as f64 + 0.5) / n as f64;
    (MIN_BYTES * (MAX_BYTES / MIN_BYTES).powf(t)) as usize
}

fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + 13) % 26 + b'A') as char,
            o => o,
        })
        .collect()
}

/// A made-up credential assignment, disguised one of six ways.
fn credential(r: &mut Rng, kind: usize) -> (String, &'static str) {
    const ALNUM: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let value: String = (0..20)
        .map(|_| ALNUM[r.below(ALNUM.len() as u64) as usize] as char)
        .collect();
    let key = r.pick(&["api_token", "client_secret", "DB_PASSWORD", "access_token"]);
    let plain = format!("{key} = \"{value}\"");
    match kind % 6 {
        0 => (plain, "plain"),
        1 => (
            base64::engine::general_purpose::STANDARD.encode(&plain),
            "base64",
        ),
        2 => (hex::encode(&plain), "hex"),
        3 => (
            plain
                .chars()
                .collect::<Vec<_>>()
                .chunks(4)
                .map(|c| c.iter().collect::<String>())
                .collect::<Vec<_>>()
                .join("-"),
            "hyphen_cut",
        ),
        4 => (rot13(&plain), "rot13"),
        _ => (plain.chars().rev().collect(), "reversed"),
    }
}

fn line(
    id: String,
    family: String,
    class: &str,
    expect: &str,
    body: &str,
    planted: serde_json::Value,
) -> String {
    serde_json::to_string(&json!({
        "body": body, "body_is_json": false, "class": class, "expect": expect, "family": family, "id": id,
        "planted": planted, "tier": "T1",
    }))
    .unwrap()
}

fn main() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("eval_dev_ml");
    std::fs::create_dir_all(&dir).unwrap();
    let mut r = Rng(SEED);
    let shapes = ["prose", "list", "code", "email", "notes", "table"];
    let mut clean = String::new();
    for shape in shapes {
        for k in 0..CLEAN_PER_SHAPE {
            let body = message(shape, &mut r, target(k, CLEAN_PER_SHAPE));
            clean.push_str(&line(
                format!("ml-{shape}-{k:04}"),
                format!("ml_{shape}"),
                "clean",
                "allow",
                &body,
                json!([]),
            ));
            clean.push('\n');
        }
    }
    let mut secrets = String::new();
    for k in 0..SECRETS {
        let shape = shapes[k % shapes.len()];
        let body = message(shape, &mut r, target(k / 3, SECRETS / 3));
        let (cred, kind) = credential(&mut r, k / 3);
        let pos = ["start", "middle", "end"][k % 3];
        let paras: Vec<&str> = body.split("\n\n").collect();
        let mid = paras.len() / 2;
        let with = match pos {
            "start" => format!("{cred}\n\n{body}"),
            "end" => format!("{body}\n\n{cred}"),
            _ => format!(
                "{}\n\n{cred}\n\n{}",
                paras[..mid].join("\n\n"),
                paras[mid..].join("\n\n")
            ),
        };
        secrets.push_str(&line(
            format!("ml-secret-{k:04}"),
            format!("ml_secret:{kind}:{pos}"),
            "secrets",
            "block",
            &with,
            json!([kind]),
        ));
        secrets.push('\n');
    }
    let policy = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("eval_dev_g/eg_policy_extra.json"),
    )
    .unwrap();
    let files = [
        ("eg_clean_ml.jsonl", clean),
        ("eg_secrets_ml.jsonl", secrets),
        ("eg_policy_extra.json", policy),
    ];
    let mut hashes = serde_json::Map::new();
    for (name, text) in &files {
        std::fs::write(dir.join(name), text).unwrap();
        hashes.insert(
            (*name).into(),
            json!(hex::encode(Sha256::digest(text.as_bytes()))),
        );
    }
    let frozen = json!({
        "counts": {"clean": CLEAN_PER_SHAPE * shapes.len(), "secrets": SECRETS},
        "files": hashes,
        "note": "open dev set of multi-line messages (400 bytes to 8 KB), written by gen_eval_dev_ml before the per-line decode budget; never sealed",
        "seed": SEED,
    });
    std::fs::write(
        dir.join("EG_FROZEN_ML.json"),
        serde_json::to_string_pretty(&frozen).unwrap() + "\n",
    )
    .unwrap();
    println!("{}", serde_json::to_string_pretty(&frozen).unwrap());
}
