//! `entropa-gate names` and `entropa-gate word`: the key holder gives a ledger its names (tenant, handle, whether the data is made up)
//! and defines own words with a description. Each is a signed record that stays for ever, so both commands show first what would be
//! signed, and write only with their last word. The first names change the ledger to version 2 records.
//!
//! What is said here is the key holder's word. Nobody checks that it is true, and every place that shows it says so.
use crate::keys::load;
use crate::opts::{self, Opts, Spec};
use crate::{work, GateError, Res};
use entropa_ledger::header::says_records_2;
use entropa_ledger::{
    marked, BodyV2, FileStore, Kind, LedgerError, LedgerKind, OwnerNames, OwnerRules, OwnerWord,
    WordList, ACTORS_V2, MAX_NAMES, MAX_OWN_WORDS, MAX_WORD_DEFINITIONS,
};
use entropa_nodecore::{
    checked, names_in_force, owner_rules, verify_covered, LedgerV2, NodeError, Receipt,
    NAMES_FIRST, SWITCH_STOPPED,
};
use std::io::Write;
use std::path::Path;

/// The last word of `names`: whoever checks this ledger must be able to read version 2.
const NAMES_LAST: &str = "--auditors-read-v2";
/// The last word of `word`.
const WORD_LAST: &str = "--forever";

const USAGE: &str = "usage: entropa-gate names --dir DIR [--ledger decisions|work] --tenant NAME|--no-tenant --handle NAME|--no-handle --synthetic yes|no [--tenant-text TEXT] [--handle-text TEXT] [--auditors-read-v2]
       entropa-gate word --dir DIR [--ledger decisions|work] --list label|reason|provider|actor --word x-WORD [--text TEXT] [--forever]
       (without the last option each shows what would be signed, and writes nothing)";

/// Said on stderr beside every answer about a version 1 decision ledger.
pub(crate) const VERSION_1: &str = "this ledger takes version 1 records: tenant, handle and synthetic are fixed text in them and say nothing about you; `entropa-gate names` changes it to version 2";

/// The options that give the names, for `names` and `init`.
pub(crate) const NAME_OPTIONS: [&str; 5] = [
    "--tenant",
    "--handle",
    "--synthetic",
    "--tenant-text",
    "--handle-text",
];
/// Those without a value.
pub(crate) const NO_NAME: [&str; 2] = ["--no-tenant", "--no-handle"];

fn folder(ledger: LedgerKind) -> &'static str {
    match ledger {
        LedgerKind::Decisions => "ledger",
        LedgerKind::Work => "work",
    }
}
fn kinds(ledger: LedgerKind) -> fn(Kind) -> bool {
    match ledger {
        LedgerKind::Decisions => |k| k == Kind::PlatinumDecision,
        LedgerKind::Work => |k| k == Kind::WorkEvent,
    }
}

/// Whether the ledger folder `ledger` was switched to version 2 records, as far as its header or its lock shows it.
pub(crate) fn is_switched(ledger: &Path) -> bool {
    says_records_2(ledger).unwrap_or(false) || ledger.join(".lock").is_dir()
}

/// A store's own reason (a closed text, never a path).
pub(crate) fn from_ledger(e: LedgerError) -> GateError {
    match e {
        LedgerError::Verify(m) => GateError::Verify(m),
        LedgerError::Invalid(m) => GateError::Invalid(m),
        LedgerError::NotImplemented => GateError::NotImplemented,
        LedgerError::Limit(m)
        | LedgerError::Io(m)
        | LedgerError::Corrupt(m)
        | LedgerError::Sign(m) => GateError::Io(format!("the ledger does not open: {m}")),
    }
}
fn from_node(e: NodeError) -> GateError {
    match e {
        NodeError::Invalid(m) => GateError::Invalid(m),
        NodeError::Verify(m) => GateError::Verify(m),
        NodeError::Io(m) => GateError::Io(m),
        NodeError::Store(_, m) => GateError::Io(format!("the ledger was not written: {m}")),
    }
}

/// The names given by the options, for the ledger `ledger`; `None` when they are not said in full, or contradict each other.
pub(crate) fn names_of(o: &Opts, ledger: LedgerKind) -> Option<OwnerNames> {
    let one = |name: &str, none: &str, text: &str| {
        let (given, text) = (o.one(name), o.one(text));
        // the name or that there is none, and no description of a name that is not there
        (given.is_some() != o.flag(none) && (given.is_some() || text.is_none()))
            .then(|| (given.map(String::from), text.map(String::from)))
    };
    let (tenant, tenant_text) = one("--tenant", "--no-tenant", "--tenant-text")?;
    let (handle, handle_text) = one("--handle", "--no-handle", "--handle-text")?;
    let synthetic = match o.one("--synthetic")? {
        "yes" => true,
        "no" => false,
        _ => return None,
    };
    Some(OwnerNames {
        ledger,
        tenant,
        handle,
        synthetic,
        tenant_text,
        handle_text,
    })
}

/// Whether these names could be the first record of a ledger: their form is right.
pub(crate) fn names_have_form(names: &OwnerNames) -> Res<()> {
    let first = OwnerRules::new(Some(names.ledger));
    // the key does not matter for that
    checked(&first, "00", 0, BodyV2::Names(names.clone()))
        .map(|_| ())
        .map_err(from_node)
}

fn said(name: &str, word: Option<&String>, text: Option<&String>) -> String {
    match (word, text) {
        (None, _) => format!("no {name}"),
        (Some(w), None) => format!("{name} \"{w}\""),
        (Some(w), Some(t)) => format!("{name} \"{w}\" ({t})"),
    }
}
fn names_text(n: &OwnerNames) -> String {
    format!(
        "{}, {}, {}",
        said("tenant", n.tenant.as_ref(), n.tenant_text.as_ref()),
        said("handle", n.handle.as_ref(), n.handle_text.as_ref()),
        marked(n.synthetic)
    )
}

/// The line a verify or a status adds for a ledger of version 2 records: the names in force and whose word they are.
pub(crate) fn names_line(rules: &OwnerRules, key_id: &str) -> Option<String> {
    names_in_force(rules).map(|n| {
        format!(
            "names: {}; the words of the holder of key {key_id}, not checked",
            names_text(n)
        )
    })
}
/// The line a status adds: how many own words each list of the ledger holds.
pub(crate) fn words_line(rules: &OwnerRules) -> String {
    let count = |l: WordList| {
        let n = rules.own_words(l);
        format!("{} {n} of {MAX_OWN_WORDS}", l.as_str())
    };
    let lists = [WordList::Label, WordList::Reason, WordList::Provider].map(count);
    format!("own words: {}", lists.join(", "))
}
/// The rules over a store that was verified or opened as the ledger `ledger`.
pub(crate) fn rules_of(store: &FileStore, ledger: LedgerKind) -> Res<OwnerRules> {
    owner_rules(store, kinds(ledger)).map_err(from_ledger)
}

/// Whether an owner's record may be written into this work ledger now.
fn work_is_ready(dir: &Path, body: &BodyV2) -> Res<()> {
    // once the switch is begun, a waiting event may need this very record: a word nobody has defined yet, or the first names
    if !is_switched(&dir.join(work::WORK)) {
        let waiting = match work::look_into_outbox(dir) {
            Ok(o) => o.pending,
            Err(work::WorkError::Io(m)) => return Err(GateError::Io(m)),
            Err(_) => return Err(GateError::Io("cannot read the outbox".into())),
        };
        if waiting > 0 {
            return Err(GateError::Invalid(format!(
                "{waiting} event(s) wait in the outbox: record them first, with `entropa-gate work replay`, then give this command again"
            )));
        }
    }
    if !matches!(body, BodyV2::Names(_)) {
        return Ok(());
    }
    if !work::is_configured(dir) {
        return Err(GateError::Invalid(
            "this node is not set up for work records, and a ledger made now could not be verified: set it up first, with `entropa-gate work \
             configure` (leave out --subject where a writer is to get an own word, and add it with --replace once the word is defined)"
                .into(),
        ));
    }
    if work::writers(dir)?
        .iter()
        .any(|w| !ACTORS_V2.contains(&w.as_str()) && !entropa_ledger::is_own_word(w))
    {
        return Err(GateError::Invalid(
            "a subject of this node writes as a handle that version 2 does not have, and could record nothing after the change: give it another one \
             first, with `entropa-gate work configure --replace`"
                .into(),
        ));
    }
    Ok(())
}

/// Whether the last word on this is the same already. Writing it again would say nothing new and use up one of the few times it can be
/// said, for ever: a start script may give the same command every day.
fn is_so(rules: &OwnerRules, body: &BodyV2) -> bool {
    match body {
        BodyV2::Names(n) => names_in_force(rules) == Some(n),
        BodyV2::Word(w) => rules
            .word_at(rules.seen(), w.list, &w.word)
            .is_some_and(|(text, _)| text == w.text.as_deref()),
        _ => false,
    }
}
const IS_SO: &str = "already in force: nothing to write";

/// What the command would do: the lines to show; `None` when it would do nothing. Reads only.
fn shown(dir: &Path, ledger: LedgerKind, body: &BodyV2, now: u64) -> Res<Option<Vec<String>>> {
    let pubkey = load(dir)?.pubkey_hex();
    if ledger == LedgerKind::Work {
        work_is_ready(dir, body)?;
    }
    let at = dir.join(folder(ledger));
    let store = FileStore::open_if_there(&at).map_err(from_ledger)?;
    let rules = match &store {
        Some(s) => {
            verify_covered(s, kinds(ledger), &pubkey).map_err(from_node)?;
            rules_of(s, ledger)?
        }
        None => OwnerRules::new(Some(ledger)),
    };
    if is_so(&rules, body) {
        return Ok(None);
    }
    let (records, now_named) = (rules.seen(), names_in_force(&rules));
    let stopped = now_named.is_none() && is_switched(&at);
    if now_named.is_none() && matches!(body, BodyV2::Word(_)) {
        let why = if stopped { SWITCH_STOPPED } else { NAMES_FIRST };
        return Err(GateError::Verify(why.into()));
    }
    let (ev, _) = checked(&rules, &pubkey, now, body.clone()).map_err(from_node)?;
    let mut out = vec![
        format!("would be signed: {}", ev.canonical()),
        format!("ledger: {}, {records} record(s) now", ledger.as_str()),
    ];
    match body {
        BodyV2::Names(n) => {
            let old = now_named.map_or("none, version 1 records".to_string(), names_text);
            out.push(format!("names now:  {old}"));
            out.push(format!("names then: {}", names_text(n)));
            out.push(format!(
                "the names can be set {MAX_NAMES} times in all; this is time {}. Records already there keep the names they were made under.",
                rules.names_set() + 1
            ));
            if now_named.is_none() {
                out.push("This cannot be undone. From then on the ledger takes version 2 records only, and everything that reads or checks it has to know \
                     version 2: auditors, monitors, and your own scripts.".into());
                out.push(
                    "Stop every program built before 28 December 2026 that writes to it first. The program entropa-platinum cannot write to such a \
                     ledger yet.".into(),
                );
            } else {
                out.push("This cannot be undone.".into());
            }
            if stopped {
                out.push(SWITCH_STOPPED.into());
            }
        }
        BodyV2::Word(w) => {
            let list = w.list.as_str();
            let times = rules.definitions(w.list, &w.word);
            out.push(if times == 0 {
                let n = rules.own_words(w.list) + 1;
                format!("word {n} of {MAX_OWN_WORDS} in the list {list}; it cannot be taken back")
            } else {
                format!(
                    "definition {} of {MAX_WORD_DEFINITIONS} of a word that is there; it cannot be taken back. Records already there keep the \
                     description they were made under.",
                    times + 1
                )
            });
        }
        _ => {}
    }
    out.push(
        "Names, words and descriptions stay readable in the ledger for ever, and a ledger may be published: no personal data. They are shown as the \
         key holder's own words, not checked."
            .into(),
    );
    Ok(Some(out))
}

/// Sign and append an owner's record; `None` when the ledger says the same already. Everything [`shown`] looks at is looked at again
/// under the writer lock.
pub(crate) fn write(
    dir: &Path,
    ledger: LedgerKind,
    body: BodyV2,
    now: u64,
) -> Res<Option<Receipt>> {
    let probe = load(dir)?;
    let pubkey = probe.pubkey_hex();
    let at = dir.join(folder(ledger));
    // what can be refused before the ledger is opened leaves no lock and no folder behind
    match &body {
        BodyV2::Names(n) => names_have_form(n)?,
        _ if !is_switched(&at) => return Err(GateError::Verify(NAMES_FIRST.into())),
        _ => {}
    }
    if ledger == LedgerKind::Work {
        work_is_ready(dir, &body)?;
    }
    let mut l = LedgerV2::open_to_switch(&at, kinds(ledger), &pubkey).map_err(from_ledger)?;
    if ledger == LedgerKind::Work {
        work_is_ready(dir, &body)?;
    }
    verify_covered(l.store(), kinds(ledger), &pubkey).map_err(from_node)?;
    if is_so(l.rules(), &body) {
        // a copy may have lost the folder that keeps older programs out
        l.close_to_version_1().map_err(from_ledger)?;
        return Ok(None);
    }
    l.append(&probe, now, body).map(Some).map_err(from_node)
}

fn ledger_of(o: &Opts) -> Option<LedgerKind> {
    match o.one("--ledger") {
        None | Some("decisions") => Some(LedgerKind::Decisions),
        Some("work") => Some(LedgerKind::Work),
        _ => None,
    }
}

/// `names` and `word`: 0 written or said already, 1 refused or failed, 2 usage, or shown only.
pub(crate) fn run(args: &[String], now: u64, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let names = args.first().map(String::as_str) == Some("names");
    let last = if names { NAMES_LAST } else { WORD_LAST };
    let once = [&["--dir", "--ledger"][..], &NAME_OPTIONS].concat();
    let spec = if names {
        Spec {
            once: &once,
            many: &[],
            flags: &["--no-tenant", "--no-handle", NAMES_LAST],
        }
    } else {
        Spec {
            once: &["--dir", "--ledger", "--list", "--word", "--text"],
            many: &[],
            flags: &[WORD_LAST],
        }
    };
    let said = opts::parse(&args[1..], &spec).and_then(|o| {
        let ledger = ledger_of(&o)?;
        let body = if names {
            BodyV2::Names(names_of(&o, ledger)?)
        } else {
            BodyV2::Word(OwnerWord {
                list: WordList::parse(o.one("--list")?)?,
                word: o.one("--word")?.to_string(),
                text: o.one("--text").map(String::from),
            })
        };
        Some((o.one("--dir")?.to_string(), ledger, body, o.flag(last)))
    });
    let Some((dir, ledger, body, for_good)) = said else {
        let _ = writeln!(err, "{USAGE}");
        return 2;
    };
    let dir = Path::new(&dir);
    if !for_good {
        return match shown(dir, ledger, &body, now) {
            Ok(None) => {
                let _ = writeln!(out, "{IS_SO}");
                0
            }
            Ok(Some(lines)) => {
                for l in lines {
                    let _ = writeln!(out, "{l}");
                }
                let _ = writeln!(
                    err,
                    "nothing was written; to sign and write it, give the same command with {last}"
                );
                2
            }
            Err(e) => {
                let _ = writeln!(err, "{e}");
                1
            }
        };
    }
    match write(dir, ledger, body, now) {
        Ok(None) => {
            let _ = writeln!(out, "{IS_SO}");
            0
        }
        Ok(Some(r)) => {
            for line in &r.set_aside {
                let _ = writeln!(err, "ledger: {line}");
            }
            let what = if names { "names set" } else { "word defined" };
            let _ = writeln!(out, "{what}: record {}, {} in all", r.index, r.size);
            0
        }
        Err(e) => {
            let _ = writeln!(err, "{e}");
            1
        }
    }
}
