#![no_main]
//! Random signed approval event sequences from a fixed small set of keys, replayed; the gate's answer is checked against what the
//! input actually signed. An allow must name an approver who may approve, is not the requester, was not revoked when it signed, and
//! really signed an approve for that request under its own id; "already used" must come from an in-time consume the requester
//! itself signed. Replay and check never panic.
use entropa_approvals::*;
use entropa_core::transparency_log::TransparencyLog;
use entropa_core::Probe;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

const NOW: u64 = 1_700_000_000;
const REVOKED_AT: usize = 4;

struct Keys {
    probes: Vec<Probe>, // owner, revoked human, requester, service, outsider (not in the directory)
    ids: Vec<String>,
    dir: Directory,
}

fn keys() -> &'static Keys {
    static K: OnceLock<Keys> = OnceLock::new();
    K.get_or_init(|| {
        let probes: Vec<Probe> = (1u8..=5)
            .map(|i| Probe::from_signing_key_hex(&hex_seed(i)).expect("seed"))
            .collect();
        let mut dir = Directory::default();
        let mut ids = Vec::new();
        let roles = [
            (Role::Human, ActionClass::ALL.to_vec(), None),
            (Role::Human, ActionClass::ALL.to_vec(), Some(REVOKED_AT)),
            (Role::Ai, vec![], None),
            (Role::Service, vec![], None),
        ];
        for (p, (role, may, rev)) in probes.iter().zip(roles) {
            ids.push(dir.add(Actor {
                pubkey_hex: p.pubkey_hex(),
                role,
                may_approve: may,
                may_attest_for: vec![],
                revoked_at: rev,
            }));
        }
        ids.push(key_id(&probes[4].pubkey_hex()));
        Keys { probes, ids, dir }
    })
}

fn hex_seed(i: u8) -> String {
    format!("{:02x}", i).repeat(32)
}

struct Req {
    /// Whether an actor of the directory signed it under its own id. The id of a request does not cover how long it is valid, so a
    /// forged one and the actor's own can have one id and end at different times.
    genuine: bool,
    id: String,
    class: ActionClass,
    subject: String,
    actor: String,
    ts: u64,
    valid: u64,
}

fuzz_target!(|data: &[u8]| {
    let k = keys();
    let mut log = TransparencyLog::new();
    let mut reqs: Vec<Req> = Vec::new();
    // (request id, signer index, claimed actor id, log index, ts) of every appended approve and consume
    let mut approves: Vec<(String, usize, String, usize)> = Vec::new();
    let mut consumes: Vec<(String, usize, String, u64)> = Vec::new();
    // the request each appended event names, by log index
    let mut names: Vec<(usize, String)> = Vec::new();
    for op in data.chunks_exact(6).take(12) {
        let signer = op[1] as usize % 5;
        // usually the signer's own id; sometimes another actor's id (a forged claim)
        let actor = if op[2] < 200 { k.ids[signer].clone() } else { k.ids[op[2] as usize % 5].clone() };
        let ts = NOW - 2_000 + u64::from(op[4]) * 16;
        let target = |reqs: &Vec<Req>| -> String {
            reqs.get(op[5] as usize % (reqs.len() + 1)).map_or_else(|| format!("{:064x}", op[5]), |r| r.id.clone())
        };
        let event = match op[0] % 4 {
            0 => {
                let class = ActionClass::ALL[op[3] as usize % ActionClass::ALL.len()];
                let subject = format!("{:064x}", op[5] % 3);
                let valid = [60, 600, 86_400][op[3] as usize % 3];
                Event::request(&actor, ts, class, &subject, "fuzz", valid)
            }
            1 => Event::approve(&actor, ts, &target(&reqs), None, None),
            2 => Event::deny(&actor, ts, &target(&reqs), [ReasonCode::NotAuthorised, ReasonCode::WrongSubject, ReasonCode::TooRisky, ReasonCode::Other][op[3] as usize % 4], None, None),
            _ => Event::consume(&actor, ts, &target(&reqs)),
        };
        let Ok(signed) = sign(&k.probes[signer], &event) else { continue };
        let Ok(index) = append_event(&mut log, &signed) else { continue };
        names.push((index, event.request_id.clone()));
        match &event.body {
            Body::Request { action_class, subject_hash, valid_for_secs, .. } => reqs.push(Req {
                genuine: signer < 4 && actor == k.ids[signer],
                id: event.request_id.clone(),
                class: *action_class,
                subject: subject_hash.clone(),
                actor: actor.clone(),
                ts,
                valid: *valid_for_secs,
            }),
            Body::Approve { .. } => approves.push((event.request_id.clone(), signer, actor.clone(), index)),
            Body::Consume => consumes.push((event.request_id.clone(), signer, actor.clone(), ts)),
            Body::Deny { .. } => {}
        }
    }
    // the request a decision is about: the first genuine one of its id, found here and not asked of the state under test
    let genuine = |id: &str| reqs.iter().find(|q| q.id == id && q.genuine);
    let state = replay(&log, &k.dir, NOW);
    assert!(state.rejected.iter().all(|r| r.index < log.len()));
    for policy in [AttestationPolicy { accepted_for: ActionClass::ALL.to_vec() }, AttestationPolicy { accepted_for: vec![] }] {
        for r in &reqs {
            match check(&state, r.class, &r.subject, NOW, &policy) {
                GateDecision::Allowed { request_id, approver, attested } => {
                    let req = genuine(&request_id).expect("allowed request was signed by its requester");
                    assert!(!attested, "no attestation was ever signed");
                    assert!(approver == k.ids[0] || approver == k.ids[1], "approver {approver} may not approve");
                    assert_ne!(approver, req.actor, "self-approval allowed");
                    assert!(NOW <= req.ts + req.valid, "allowed after expiry");
                    assert!(
                        !names.iter().any(|(i, id)| *id == request_id && state.rejected.iter().any(|r| r.index == *i)),
                        "allowed although an event that names it was rejected"
                    );
                    assert!(
                        approves.iter().any(|(rid, s, a, idx)| *rid == request_id
                            && k.ids[*s] == approver
                            && *a == approver
                            && (approver != k.ids[1] || *idx < REVOKED_AT)),
                        "no matching approve signed by {approver} under its own id"
                    );
                }
                GateDecision::Blocked(BlockReason::AlreadyUsed) => {
                    assert!(
                        reqs.iter().filter(|q| q.class == r.class && q.subject == r.subject).filter_map(|q| genuine(&q.id)).any(|q| consumes
                            .iter()
                            .any(|(rid, s, a, ts)| *rid == q.id && k.ids[*s] == q.actor && *a == q.actor && *ts <= q.ts + q.valid)),
                        "already used without an in-time consume signed by the requester"
                    );
                }
                GateDecision::Blocked(_) => {}
            }
        }
    }
});
