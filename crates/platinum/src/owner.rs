//! `entropa-platinum names` and `entropa-platinum word`: what the shared code of both commands (`entropa_nodecore::owner`) needs to know of
//! this program and its nodes. Names stand in the decision ledger only.
use crate::{node_signer_for, Ledger, Res};
use entropa_core::CheckpointSigner;
use entropa_ledger::{BodyV2, FileStore, LedgerKind};
use entropa_nodecore::owner::{self, Program};
use entropa_nodecore::NodeError;
use std::io::Write;
use std::path::Path;

const NAME: &str = "entropa-platinum";
const USAGE: &str = "usage: entropa-platinum names DIR --tenant NAME|--no-tenant --handle NAME|--no-handle --synthetic yes|no [--tenant-text TEXT] [--handle-text TEXT] [--auditors-read-v2]
       entropa-platinum word DIR --list label|reason|provider --word x-WORD [--text TEXT] [--forever]
       (for the decision ledger; without the last option each shows what would be signed, and writes nothing)";
/// The setting of a server that shares its storage with others.
const LEASE_SETTING: &str = "PLATINUM_LEASE_BUCKET";

/// Refuses a command that writes into a ledger's folder where a writer lease is set, or the setting is no text: the file lock does not reach
/// another machine, and no command holds the lease.
pub fn no_lease() -> Result<(), String> {
    let set = std::env::var_os(LEASE_SETTING)
        .is_some_and(|v| v.to_str().is_none_or(|v| !v.trim().is_empty()));
    if set {
        return Err(format!(
            "{LEASE_SETTING} is set: only the server holds the writer lease, so in this release no other command writes into a ledger on shared \
             storage (log, log-evidence, log-council, names, word, and an export that asks witnesses); send it to the server"
        ));
    }
    Ok(())
}

struct Platinum;

impl Program for Platinum {
    fn usage(&self) -> &str {
        USAGE
    }
    fn signer(
        &self,
        dir: &Path,
        _ledger: LedgerKind,
    ) -> Result<Box<dyn CheckpointSigner>, NodeError> {
        node_signer_for(dir, Ledger::Decisions).map_err(NodeError::Io)
    }
    fn ready(&self, _dir: &Path, _ledger: LedgerKind, _body: &BodyV2) -> Result<(), NodeError> {
        no_lease().map_err(NodeError::Io)
    }
    fn error_text(&self, e: NodeError) -> String {
        format!("error: {}", error_text(e))
    }
    fn name(&self) -> &str {
        NAME
    }
    fn before_first_names(&self) -> Option<&str> {
        Some("Not in this release for a node on shared storage or with a writer lease. This command cannot see that by itself: it reads only the settings it is started with.")
    }
}

/// A text of the node core as this program says it.
pub(crate) fn in_our_words(text: &str) -> String {
    owner::as_said_by(NAME, text)
}
pub(crate) fn error_text(e: NodeError) -> String {
    in_our_words(&e.to_string())
}

/// The names line of a decision ledger that was verified.
pub(crate) fn names_of(store: &FileStore, pubkey_hex: &str) -> Res<Option<String>> {
    let rules = owner::rules_of(store, LedgerKind::Decisions).map_err(error_text)?;
    Ok(owner::names_line(
        &rules,
        &entropa_approvals::key_id(pubkey_hex),
    ))
}

/// `names DIR ...` and `word DIR ...`: 0 written or said already, 1 refused or failed, 2 usage, or shown only.
pub fn run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut call = args.to_vec();
    // the node is the first word here; another ledger than the one of the decisions cannot be named
    if call.len() < 2 || call.iter().any(|a| a == "--ledger") {
        let _ = writeln!(err, "{USAGE}");
        return 2;
    }
    call.insert(1, "--dir".into());
    owner::run(&Platinum, &call, crate::now(), out, err)
}
