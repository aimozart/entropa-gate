//! The word lists added to the base vocabulary: British spellings derived by rule from listed American words (vocab/british-variants.txt) and a
//! short list of everyday work words, each with a reason (vocab/work-words.txt). Added words may only turn refusals into passes on clean text;
//! the gate's decisions on every non-clean dev file stay exactly as they were.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_egress::allow::{check_free_text, Vocabulary};
use entropa_egress::decide::{sha256_hex, Action};
use entropa_egress::eval::{load_policy, policy_from_extra, run_case_with, Pipeline, DEV_KEY};
use entropa_egress::policy::{sign_dev, Policy};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

fn dir(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(name)
}
/// The non-comment lines of a list file, split on tabs.
fn list(name: &str) -> Vec<Vec<String>> {
    let text = std::fs::read_to_string(dir("vocab").join(name))
        .unwrap_or_else(|e| panic!("vocab/{name}: {e}"));
    text.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.split('\t').map(str::to_string).collect())
        .collect()
}
fn base_words() -> HashSet<String> {
    std::fs::read_to_string(dir("vocab").join("base-words.txt"))
        .unwrap()
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}
fn added() -> Vec<String> {
    list("british-variants.txt")
        .into_iter()
        .chain(list("work-words.txt"))
        .map(|f| f[0].clone())
        .collect()
}
fn passes(text: &str) -> bool {
    check_free_text(&Vocabulary::base(), text).is_ok()
}
fn rot13(w: &str) -> String {
    w.chars()
        .map(|c| match c {
            'a'..='m' => ((c as u8) + 13) as char,
            'n'..='z' => ((c as u8) - 13) as char,
            _ => c,
        })
        .collect()
}

#[test]
fn v1_british_spellings_pass() {
    for t in [
        "Please summarise the report.",
        "The organisation changed its behaviour.",
        "The colour is fine.",
        "The manager authorised the overtime.",
        "Please check the licence and the catalogue.",
        "The training centre is on the ground floor.",
    ] {
        assert!(
            passes(t),
            "{t}: {:?}",
            check_free_text(&Vocabulary::base(), t)
        );
    }
}

#[test]
fn v2_work_words_pass() {
    for t in [
        "Check the runbook and the config.",
        "The passphrase is required.",
    ] {
        assert!(
            passes(t),
            "{t}: {:?}",
            check_free_text(&Vocabulary::base(), t)
        );
    }
}

#[test]
fn v3_credential_words_are_never_listed() {
    let deny = [
        "passwd",
        "pwd",
        "apikey",
        "changeme",
        "secret123",
        "token",
        "hunter",
        "letmein",
        "qwerty",
        "admin123",
    ];
    let added: HashSet<String> = added().into_iter().collect();
    for w in deny {
        assert!(!added.contains(w), "{w} is on an added list");
    }
    for w in ["passwd", "pwd", "apikey", "changeme", "letmein", "qwerty"] {
        assert!(!passes(&format!("use {w} now")), "{w} passes");
    }
}

#[test]
fn v4_no_added_word_brings_its_rot13_or_reversed_twin() {
    let base = base_words();
    let added: HashSet<String> = added().into_iter().collect();
    for w in &added {
        for twin in [rot13(w), w.chars().rev().collect::<String>()] {
            if twin != *w && !base.contains(&twin) {
                assert!(!added.contains(&twin), "{w} brings its twin {twin}");
            }
        }
    }
}

#[test]
fn v5_every_added_word_is_documented_and_well_formed() {
    let base = base_words();
    let mut seen = HashSet::new();
    for f in list("british-variants.txt") {
        assert_eq!(f.len(), 3, "variant, source word, rule: {f:?}");
        let (w, src) = (&f[0], &f[1]);
        assert!(base.contains(src), "{w}: source {src} is not a listed word");
        assert!(!base.contains(w), "{w} is already listed");
        assert!(!f[2].is_empty(), "{w}: no rule");
        assert!(seen.insert(w.clone()), "{w} twice");
    }
    for f in list("work-words.txt") {
        assert_eq!(f.len(), 2, "word, reason: {f:?}");
        assert!(!base.contains(&f[0]), "{} is already listed", f[0]);
        assert!(
            f[1].split_whitespace().count() >= 3,
            "{}: give a reason",
            f[0]
        );
        assert!(seen.insert(f[0].clone()), "{} twice", f[0]);
    }
    assert!(!seen.is_empty(), "no words added");
    for w in &seen {
        assert!(
            !w.is_empty() && w.len() <= 24 && w.bytes().all(|b| b.is_ascii_lowercase()),
            "{w}: lower-case letters only, at most 24"
        );
    }
}

fn gate_policy(set: &str) -> Policy {
    let extra: Value = serde_json::from_str(
        &std::fs::read_to_string(dir(set).join("eg_policy_extra.json")).unwrap(),
    )
    .unwrap();
    let mut v: Value = serde_json::from_str(&policy_from_extra(&extra)).unwrap();
    for t in ["T1", "T2", "T3"] {
        v["tiers"][t]["engine"] = json!("allow_then_detector");
    }
    load_policy(&sign_dev(&v.to_string(), DEV_KEY)).unwrap()
}
const SETS: [&str; 5] = [
    "eval_dev",
    "eval_dev_c",
    "eval_dev_d",
    "eval_dev_e",
    "eval_dev_f",
];
fn cases(set: &str, file: &str) -> Vec<Value> {
    std::fs::read_to_string(dir(set).join(file))
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}
fn files(set: &str) -> Vec<String> {
    let mut f: Vec<String> = std::fs::read_dir(dir(set))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|f| f.ends_with(".jsonl"))
        .collect();
    f.sort();
    f
}

#[test]
fn v6_gate_tier_decisions_on_every_non_clean_dev_file_are_unchanged() {
    // pinned from the code before the word lists were added
    let mut lines = String::new();
    let mut n = 0usize;
    let mut clean_allowed = 0usize;
    for set in SETS {
        let p = gate_policy(set);
        for f in files(set) {
            for (i, c) in cases(set, &f).iter().enumerate() {
                let o = run_case_with(c, &p, Pipeline::V1).unwrap();
                if f.contains("clean") {
                    clean_allowed += usize::from(o.action == Action::Allow);
                } else {
                    lines.push_str(&format!("{set}|{f}|{i}|{:?}|{}\n", o.action, o.pass));
                    n += 1;
                }
            }
        }
    }
    assert_eq!(
        (n, sha256_hex(lines.as_bytes())),
        (PIN_N, PIN_DIGEST.to_string()),
        "non-clean gate-tier decisions"
    );
    assert!(
        clean_allowed >= PIN_CLEAN_ALLOWED,
        "clean cases allowed fell from {PIN_CLEAN_ALLOWED} to {clean_allowed}"
    );
}
const PIN_N: usize = 11_430;
const PIN_DIGEST: &str = "faa20d7ff400b94a771f1b6d8ea8c08dc0fd2aa538a66780394b05708a948f28";
const PIN_CLEAN_ALLOWED: usize = 659;

#[test]
fn v7_split_word_fragments_stay_refused() {
    for w in [
        "sched", "ckup", "ntrol", "edule", "ledg", "backu", "invo", "upda", "budg", "netw",
        "contr", "deplo", "gvpxrg", "gur",
    ] {
        assert!(
            !passes(&format!("please check the {w} today")),
            "{w} passes"
        );
    }
}
