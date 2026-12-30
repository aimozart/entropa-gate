//! The one writer of version 2 records. It reads the whole ledger, asks its rules ([`OwnerRules`]) and the form of the new record, and
//! only then signs and writes; a refused record changes nothing. It also makes the switch: the first `owner.names` closes a ledger to
//! every writer of version 1 records, for ever.
use crate::{
    append_checked, closed, covered_records, num, parse, set_aside_uncovered, short_token, text,
    ts, NodeError, Receipt, StoreStage, DECISION_FIELDS,
};
use entropa_core::transparency_log::{decode_record, encode_record};
use entropa_core::CheckpointSigner;
use entropa_ledger::{
    decode_any, decode_event_v2, platinum_subject, AnyEvent, BodyV2, Decision, DecisionV2, EventV2,
    FileStore, Kind, LedgerError, LedgerKind, LedgerStore, ModelV2, OwnerNames, OwnerRules, Whose,
    WordList,
};
use std::path::Path;

/// What is said of a ledger whose header says version 2 and that holds no version 2 record.
pub const SWITCH_STOPPED: &str = "the header of this ledger says version 2, but it holds no version 2 record: either the change to version 2 was stopped, and \
     `entropa-gate names` finishes it, or the ledger was cut back; compare the number of its records with an anchor or a witness \
     before you go on (docs/RUNBOOK-FAILURES.md, \"A ledger with version 2 records\")";
/// What is said of a ledger that was never switched, of every version 2 record but its names.
pub const NAMES_FIRST: &str =
    "this ledger holds version 1 records only: its names come first, with `entropa-gate names`";

/// A ledger of version 2 records, or one that can be switched, open for writing: nobody else writes to it as long as this is there.
#[derive(Debug)]
pub struct LedgerV2 {
    store: FileStore,
    rules: OwnerRules,
    pubkey: String,
}

impl LedgerV2 {
    /// Open the ledger folder `ledger`, whose header says version 2, as the holder of `pubkey_hex`; `accept` says which version 1
    /// kinds it may hold. Every record under a checkpoint is read and must keep the rules. (Signatures are checked by a verify.)
    pub fn open(
        ledger: &Path,
        accept: fn(Kind) -> bool,
        pubkey_hex: &str,
    ) -> Result<LedgerV2, LedgerError> {
        LedgerV2::of(
            FileStore::open_to_append_2(ledger, pubkey_hex)?,
            accept,
            pubkey_hex,
        )
    }
    /// [`LedgerV2::open`], also for a ledger of version 1 records, or none yet. Opening it switches nothing: the first names do.
    pub fn open_to_switch(
        ledger: &Path,
        accept: fn(Kind) -> bool,
        pubkey_hex: &str,
    ) -> Result<LedgerV2, LedgerError> {
        LedgerV2::of(
            FileStore::open_to_switch(ledger, pubkey_hex)?,
            accept,
            pubkey_hex,
        )
    }
    fn of(
        store: FileStore,
        accept: fn(Kind) -> bool,
        pubkey_hex: &str,
    ) -> Result<LedgerV2, LedgerError> {
        Ok(LedgerV2 {
            rules: owner_rules(&store, accept)?,
            store,
            pubkey: pubkey_hex.to_string(),
        })
    }
    /// The records, with one a stopped writer may have left without its checkpoint.
    pub fn store(&self) -> &FileStore {
        &self.store
    }
    /// The rules, with every record under a checkpoint taken.
    pub fn rules(&self) -> &OwnerRules {
        &self.rules
    }
    /// The names in force; `None` in a ledger that holds no version 2 record.
    pub fn names(&self) -> Option<&OwnerNames> {
        names_in_force(&self.rules)
    }
    /// Put back what keeps writers of version 1 records out of a ledger that holds names, where it is missing. Every append does it too.
    pub fn close_to_version_1(&mut self) -> Result<(), LedgerError> {
        match self.names() {
            Some(_) => self.store.switch_to_version_2(),
            None => Err(LedgerError::Verify(NAMES_FIRST.into())),
        }
    }
    /// Append one record under a checkpoint, signed by `signer`, at the time `ts`.
    pub fn append(
        &mut self,
        signer: &dyn CheckpointSigner,
        ts: u64,
        body: BodyV2,
    ) -> Result<Receipt, NodeError> {
        #[cfg(feature = "faults")]
        crate::arm_faults();
        if signer.pubkey_hex() != self.pubkey {
            return Err(NodeError::Verify(
                "the signer's key is not the one the ledger was opened for".into(),
            ));
        }
        if self.names().is_none() && !matches!(body, BodyV2::Names(_)) {
            let switched = self.store.holds_version_2().map_err(open_error)?;
            let why = if switched {
                SWITCH_STOPPED
            } else {
                NAMES_FIRST
            };
            return Err(NodeError::Verify(why.into()));
        }
        let (mut ev, rules) = checked(&self.rules, &self.pubkey, ts, body)?;
        ev.sig = signer
            .try_sign_hex(&ev.digest())
            .map_err(|e| NodeError::Io(e.to_string()))?;
        let payload = ev.text();
        // what is written is what a reader takes, signature and size with it
        if decode_event_v2(&payload).as_ref() != Ok(&ev) {
            return Err(NodeError::Io("the signed event does not read back".into()));
        }
        let record = encode_record(&payload, Some(ev.kind()))
            .map_err(|_| NodeError::Invalid("record too large".into()))?;
        let set_aside = set_aside_uncovered(&mut self.store)?;
        self.store.switch_to_version_2().map_err(open_error)?;
        let mut r = append_checked(&mut self.store, signer, &record, ts)?;
        self.rules = rules;
        r.set_aside = set_aside;
        if let BodyV2::Decision(d) = ev.body {
            r.subject_hash = d.subject_hash;
        }
        Ok(r)
    }
}

/// The event `body` would be, unsigned, and the rules with it taken; or why it is refused. Nothing is signed or written.
pub fn checked(
    rules: &OwnerRules,
    pubkey_hex: &str,
    ts: u64,
    body: BodyV2,
) -> Result<(EventV2, OwnerRules), NodeError> {
    let mut ev = EventV2 {
        key_id: entropa_approvals::key_id(pubkey_hex),
        ts,
        body,
        sig: "00".into(),
    };
    if let Some(list) = unknown_word(rules, &ev.body) {
        return Err(NodeError::Invalid(format!(
            "{}: an owner's word that no record before it defines, or no word of this list; define your own, which begins with x-, \
             with `entropa-gate word`",
            list.as_str()
        )));
    }
    let refused = |e| match e {
        LedgerError::Invalid(m) | LedgerError::Limit(m) => NodeError::Invalid(m),
        e => open_error(e),
    };
    decode_event_v2(&ev.text()).map_err(refused)?;
    let mut rules = rules.clone();
    let event = AnyEvent::V2(Box::new(ev));
    rules
        .next(&event)
        .map_err(|why| NodeError::Invalid(why.into()))?;
    let AnyEvent::V2(back) = event else {
        return Err(NodeError::Io("not a version 2 event".into()));
    };
    ev = *back;
    ev.sig = String::new();
    Ok((ev, rules))
}

/// The first list in which `body` uses a word that is neither built in nor defined.
fn unknown_word(rules: &OwnerRules, body: &BodyV2) -> Option<WordList> {
    let used = match body {
        BodyV2::Decision(d) => vec![
            (WordList::Label, &d.label),
            (WordList::Reason, &d.reason),
            (WordList::Provider, &d.agent.provider),
        ],
        BodyV2::Work(w) => vec![(WordList::Actor, &w.actor)],
        _ => return None,
    };
    used.into_iter()
        .find(|(list, w)| !knows(rules, *list, w))
        .map(|(list, _)| list)
}

/// Whether the next record may use `word` of `list`: a built-in word, or an own word defined by now.
pub fn knows(rules: &OwnerRules, list: WordList, word: &str) -> bool {
    list.built_in().contains(&word) || rules.word_at(rules.seen(), list, word).is_some()
}

/// The names the next record is written under.
pub fn names_in_force(rules: &OwnerRules) -> Option<&OwnerNames> {
    rules.names_at(rules.seen()).map(|(n, _)| n)
}

fn open_error(e: LedgerError) -> NodeError {
    match e {
        LedgerError::Verify(m) => NodeError::Verify(m),
        e => NodeError::Store(StoreStage::Open, format!("{e:?}")),
    }
}

/// The rules over the records of `store` that a checkpoint covers, for a ledger that holds the version 1 kinds `accept` takes; or
/// which record breaks one. No signature is checked here.
pub fn owner_rules(store: &FileStore, accept: fn(Kind) -> bool) -> Result<OwnerRules, LedgerError> {
    let mut rules = OwnerRules::new(LedgerKind::of(accept));
    for i in 0..covered_records(store) {
        let broken = |why: &str| LedgerError::Verify(format!("record {i}: {why}"));
        let ev = store
            .record(i)
            .and_then(|r| decode_record(&r).ok())
            .and_then(|(payload, _)| decode_any(&payload).ok())
            .ok_or_else(|| broken("the event does not decode"))?;
        rules.next(&ev).map_err(broken)?;
        if !ev.fits(accept) {
            return Err(broken("not an accepted kind for this ledger"));
        }
    }
    Ok(rules)
}

/// One AI-decision request, with the fields of [`crate::decision_fields`], as a version 2 record of `whose`, and its time. A request
/// names nobody: whose record it is stands in the ledger.
pub fn decision_v2(request: &str, whose: &Whose) -> Result<(BodyV2, u64), NodeError> {
    let v = parse(request, &DECISION_FIELDS)?;
    let subject = platinum_subject(text(&v, "input")?, text(&v, "output")?, text(&v, "run_id")?)
        .map_err(|e| NodeError::Invalid(format!("{e:?}")))?;
    let body = BodyV2::Decision(DecisionV2 {
        whose: whose.clone(),
        subject_hash: subject,
        label: text(&v, "label")?.to_string(),
        decision: closed(Decision::parse(text(&v, "decision")?), "decision")?,
        reason: text(&v, "reason")?.to_string(),
        agent: ModelV2 {
            provider: text(&v, "provider")?.to_string(),
            model_id: short_token(&v, "model_id")?.to_string(),
            input_tokens: num(&v, "input_tokens")?,
            output_tokens: num(&v, "output_tokens")?,
            cost_micro_usd: num(&v, "cost_micro_usd")?,
        },
    });
    Ok((body, ts(&v)?))
}
