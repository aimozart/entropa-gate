//! `entropa-gate names` and `entropa-gate word`: what the shared code of both commands (`entropa_nodecore::owner`) needs to know of this
//! program and its nodes.
use crate::keys::load;
use crate::{work, GateError, Res};
use entropa_core::CheckpointSigner;
use entropa_ledger::{BodyV2, FileStore, LedgerKind, OwnerNames, OwnerRules, ACTORS_V2};
use entropa_nodecore::owner::{self, Program};
pub(crate) use entropa_nodecore::owner::{
    is_switched, names_line, names_of, words_line, NAME_OPTIONS, NO_NAME,
};
use entropa_nodecore::{NodeError, Receipt};
use std::io::Write;
use std::path::Path;

const USAGE: &str = "usage: entropa-gate names --dir DIR [--ledger decisions|work] --tenant NAME|--no-tenant --handle NAME|--no-handle --synthetic yes|no [--tenant-text TEXT] [--handle-text TEXT] [--auditors-read-v2]
       entropa-gate word --dir DIR [--ledger decisions|work] --list label|reason|provider|actor --word x-WORD [--text TEXT] [--forever]
       (without the last option each shows what would be signed, and writes nothing)";

/// Said on stderr beside every answer about a version 1 decision ledger.
pub(crate) const VERSION_1: &str = "this ledger takes version 1 records: tenant, handle and synthetic are fixed text in them and say nothing about you; `entropa-gate names` changes it to version 2";

struct Gate;

impl Program for Gate {
    fn usage(&self) -> &str {
        USAGE
    }
    /// One key signs both ledgers of a node of this program.
    fn signer(
        &self,
        dir: &Path,
        _ledger: LedgerKind,
    ) -> Result<Box<dyn CheckpointSigner>, NodeError> {
        Ok(Box::new(load(dir).map_err(to_node)?))
    }
    fn ready(&self, dir: &Path, ledger: LedgerKind, body: &BodyV2) -> Result<(), NodeError> {
        match ledger {
            LedgerKind::Decisions => Ok(()),
            LedgerKind::Work => work_is_ready(dir, body).map_err(to_node),
        }
    }
    fn error_text(&self, e: NodeError) -> String {
        from_node(e).to_string()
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
fn to_node(e: GateError) -> NodeError {
    match e {
        GateError::Invalid(m) => NodeError::Invalid(m),
        GateError::Verify(m) => NodeError::Verify(m),
        GateError::Io(m) => NodeError::Io(m),
        GateError::NotImplemented => NodeError::Io("not yet implemented".into()),
    }
}

/// See [`owner::names_have_form`].
pub(crate) fn names_have_form(names: &OwnerNames) -> Res<()> {
    owner::names_have_form(names).map_err(from_node)
}

/// The rules over a store that was verified or opened as the ledger `ledger`.
pub(crate) fn rules_of(store: &FileStore, ledger: LedgerKind) -> Res<OwnerRules> {
    owner::rules_of(store, ledger).map_err(from_node)
}

/// See [`owner::write`].
pub(crate) fn write(
    dir: &Path,
    ledger: LedgerKind,
    body: BodyV2,
    now: u64,
) -> Res<Option<Receipt>> {
    owner::write(&Gate, dir, ledger, body, now).map_err(from_node)
}

/// See [`owner::run`].
pub(crate) fn run(args: &[String], now: u64, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    owner::run(&Gate, args, now, out, err)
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
