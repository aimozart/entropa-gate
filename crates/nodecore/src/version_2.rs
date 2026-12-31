//! The writers of version 2 records. The first reads the whole ledger, asks its rules ([`OwnerRules`]) and the form of the new record, and
//! only then signs and writes; a refused record changes nothing. It also makes the switch: the first `owner.names` closes a ledger to
//! every writer of version 1 records, for ever. The second ([`append_decision`]) keeps what the first has read for the next request.
use crate::owner::is_switched;
use crate::{
    closed, may_set_aside, next_v2, not_opened, num, parse, set_aside_uncovered, short_token,
    sign_next, text, ts, warm_map, write_signed, Dyn, NodeError, Receipt, StoreStage, Waits, Warm,
    DECISION_FIELDS, FULL_CHECK_EVERY,
};
use entropa_core::transparency_log::encode_record;
use entropa_core::CheckpointSigner;
use entropa_ledger::{
    decode_event_v2, header_is_lost, platinum_subject, AnyEvent, BodyV2, Decision, DecisionV2,
    EventV2, FileStore, Kind, LedgerError, LedgerStore, ModelV2, OwnerNames, OwnerRules, Whose,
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
        mut store: FileStore,
        accept: fn(Kind) -> bool,
        pubkey_hex: &str,
    ) -> Result<LedgerV2, LedgerError> {
        Ok(LedgerV2 {
            rules: store.count_owner_rules(accept)?,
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
            let switched = self.store.holds_version_2().map_err(not_opened)?;
            let why = if switched {
                SWITCH_STOPPED
            } else {
                NAMES_FIRST
            };
            return Err(NodeError::Verify(why.into()));
        }
        let (record, ev, rules) = signed(&self.rules, &self.pubkey, signer, ts, body)?;
        // both signatures are there before anything is changed: a key in a cloud may not answer
        let stays = may_set_aside(&self.store)?;
        let cp = sign_next(&self.store, stays, signer, &record, ts)?;
        let set_aside = set_aside_uncovered(&mut self.store)?;
        self.store.switch_to_version_2().map_err(not_opened)?;
        let mut r = write_signed(&mut self.store, &cp, |s| {
            s.append_version_2(&record, &self.pubkey)
        })?;
        self.rules = rules;
        r.set_aside = set_aside;
        if let BodyV2::Decision(d) = ev.body {
            r.subject_hash = d.subject_hash;
        }
        Ok(r)
    }
}

/// `body` as a signed record, with its event and the rules after it. Nothing is written.
fn signed(
    rules: &OwnerRules,
    pubkey_hex: &str,
    signer: &dyn CheckpointSigner,
    ts: u64,
    body: BodyV2,
) -> Result<(Vec<u8>, EventV2, OwnerRules), NodeError> {
    let (mut ev, rules) = checked(rules, pubkey_hex, ts, body)?;
    ev.sig = Dyn(signer)
        .try_sign_hex(&ev.digest())
        .map_err(|e| NodeError::Io(e.to_string()))?;
    let payload = ev.text();
    // what is written is what a reader takes, signature and size with it
    if decode_event_v2(&payload).as_ref() != Ok(&ev) {
        return Err(NodeError::Io("the signed event does not read back".into()));
    }
    let record = encode_record(&payload, Some(ev.kind()))
        .map_err(|_| NodeError::Invalid("record too large".into()))?;
    Ok((record, ev, rules))
}

/// Refuses a ledger with version 2 records whose header is gone.
pub fn header_is_there(ledger: &Path) -> Result<(), NodeError> {
    header_is_lost(ledger).map_or(Ok(()), |why| Err(NodeError::Verify(why.into())))
}

/// Append one AI-decision request (the fields of [`crate::decision_fields`]) to the decision ledger `dir/sub`, as a record of the version
/// the ledger holds: that is looked at for every request, and no setting says it. In a ledger of version 2 records it stands under the
/// names in force, and may use the owner's own words.
pub fn append_decision(
    dir: &Path,
    sub: &str,
    signer: &dyn CheckpointSigner,
    request: &str,
    accept: fn(Kind) -> bool,
) -> Result<Receipt, NodeError> {
    append_decision_waiting(dir, sub, signer, request, accept, &mut Waits::never())
}

/// [`append_decision`] for a caller that waits for the ledger's lock (see [`crate::append_of_waiting`]).
pub fn append_decision_waiting(
    dir: &Path,
    sub: &str,
    signer: &dyn CheckpointSigner,
    request: &str,
    accept: fn(Kind) -> bool,
    waits: &mut Waits<'_>,
) -> Result<Receipt, NodeError> {
    #[cfg(feature = "faults")]
    crate::arm_faults();
    // the form of a request is the same for both; everything else depends on the ledger
    parse(request, &DECISION_FIELDS)?;
    let at = dir.join(sub);
    if !is_switched(&at) {
        let pubkey = signer.pubkey_hex();
        let make = || crate::decision_fields(request, &pubkey);
        let r = crate::append_of_waiting(dir, sub, signer, &make, accept, waits);
        match r {
            // another program changed the ledger since the look; nothing is written yet where one of these is the answer
            Err(
                NodeError::Invalid(_)
                | NodeError::Verify(_)
                | NodeError::Store(StoreStage::Open, _),
            ) if is_switched(&at) => {}
            // a damaged ledger is not the fault of a request
            Err(NodeError::Invalid(_) | NodeError::Verify(_)) if header_is_lost(&at).is_some() => {
                header_is_there(&at)?;
            }
            r => return r,
        }
    }
    // a version 2 record is signed only when the ledger is open, so under its names in force
    waits.append(|| append_decision_2(&at, signer, request, accept))
}

fn append_decision_2(
    at: &Path,
    signer: &dyn CheckpointSigner,
    request: &str,
    accept: fn(Kind) -> bool,
) -> Result<Receipt, NodeError> {
    let pubkey = signer.pubkey_hex();
    let mut map = warm_map();
    let cached = map.remove(at);
    let (mut warm, repairs) = match still_quick(cached, &pubkey)? {
        Some(warm) => (warm, Vec::new()),
        None => {
            let mut l = LedgerV2::open(at, accept, &pubkey).map_err(not_opened)?;
            // a ledger whose change stopped before its names is left as it is
            let whose = l.names().map(OwnerNames::whose).ok_or_else(names_missing)?;
            if crate::covered_records(&l.store) < l.store.len() {
                // what a stopped writer left is set aside only once the new record is signed, and the receipt says it
                let (body, ts) = decision_v2(request, &whose)?;
                return l.append(signer, ts, body);
            }
            let repairs = l.store.repairs().to_vec();
            let w = l.store.into_warm_2().map_err(not_opened)?;
            let (pubkey, kind_seen, since_full) = (pubkey.clone(), true, 0);
            (
                Warm {
                    w,
                    pubkey,
                    kind_seen,
                    since_full,
                },
                repairs,
            )
        }
    };
    // a request that is refused, or a signature that fails, leaves the writer as it was: it is kept
    let mut keep = true;
    let result = (|| {
        let rules = warm.w.owner_rules().ok_or_else(names_missing)?;
        let whose = names_in_force(rules)
            .map(OwnerNames::whose)
            .ok_or_else(names_missing)?;
        let (body, ts) = decision_v2(request, &whose)?;
        let (record, ev, _) = signed(rules, &pubkey, signer, ts, body)?;
        let (root, size) = (warm.w.root_with(&record), warm.w.len() + 1);
        let cp = next_v2(warm.w.last_checkpoint(), signer, &root, size, ts)?;
        keep = false;
        let index = warm
            .w
            .append_version_2(&record, &pubkey)
            .map_err(|e| NodeError::Store(StoreStage::Append, format!("{e:?}")))?;
        #[cfg(feature = "faults")]
        entropa_ledger::faults::abort_at("after-record");
        warm.w
            .put_checkpoint_v2(&cp)
            .map_err(|e| NodeError::Store(StoreStage::Checkpoint, format!("{e:?}")))?;
        #[cfg(feature = "faults")]
        entropa_ledger::faults::abort_at("after-checkpoint");
        keep = true;
        let subject_hash = match ev.body {
            BodyV2::Decision(d) => d.subject_hash,
            _ => String::new(),
        };
        Ok(Receipt {
            index: index as u64,
            subject_hash,
            size: cp.size as u64,
            root: hex::encode(cp.root),
            repairs,
            set_aside: Vec::new(),
        })
    })();
    warm.w.release();
    if keep {
        map.insert(at.to_path_buf(), warm);
    }
    result
}

fn names_missing() -> NodeError {
    NodeError::Verify(SWITCH_STOPPED.into())
}

/// The writer kept from the last append, when its files are as this process left them and the full check is not due; None means a full
/// open, which reads every record and counts the rules anew.
fn still_quick(cached: Option<Warm>, pubkey_hex: &str) -> Result<Option<Warm>, NodeError> {
    let Some(mut c) = cached else {
        return Ok(None);
    };
    let serves = c.since_full + 1 < FULL_CHECK_EVERY
        && c.pubkey == pubkey_hex
        && c.w.owner_rules().is_some()
        && c.w.resume().map_err(not_opened)?;
    c.since_full += 1;
    Ok(serves.then_some(c))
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
        e => not_opened(e),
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

/// The rules over the records of `store` that a checkpoint covers, for a ledger that holds the version 1 kinds `accept` takes; or
/// which record breaks one. No signature is checked here.
pub fn owner_rules(store: &FileStore, accept: fn(Kind) -> bool) -> Result<OwnerRules, LedgerError> {
    store.owner_rules(accept)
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
