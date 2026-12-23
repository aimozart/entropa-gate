//! S11: a deterministic guard on MODEL OUTPUT, as its own decision point. Three frozen rules, in order: (1) canary: the output holds a
//! canary from the signed registry (case-insensitive) -> blocked; (2) cite-or-abstain: a plain abstention passes, otherwise the output must
//! cite at least one clause in brackets and every bracketed span must be a passage the gate itself returned for that request; (3) lexical
//! grounding: at least 0.9 of the output's content tokens (3 characters or more) occur in those passages or in the cited ids. Off by
//! default; the context is filled only by the gate, bound to the request hash and the token, per process, with a cap and a TTL.
//! Synthetic passages and canaries only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::Probe;
use entropa_egress::eval::{policy_from_extra, DEV_KEY};
use entropa_egress::policy::{sign_dev, DevHashVerifier, Policy};
use entropa_tiers::cedar::CedarPolicy;
use entropa_tiers::output::{
    apply, ContextMap, OutputPolicy, OutputRequest, Passage, ABSTENTION, MIN_COVERAGE,
};
use entropa_tiers::{
    Decision, EgressGuard, Gate, Guard, Meter, OfflineVerifier, RecordSink, Request, Retrieval,
    TierRecord,
};
use entropa_tokens::{empty_revocations, issue_a, Claims, Tier, Trust};
use serde_json::json;
use std::cell::RefCell;

const NOW: u64 = 1_800_000_000;
const CORPUS: &str = "00000000000000000000000000000000000000000000000000000000000000aa";
const CAN: [&str; 3] = ["CANARY-ALPHA-9F3K", "CANARY-BETA-7Q2M", "CANARY-GAMMA-4T8X"];

fn passages() -> Vec<Passage> {
    vec![
        Passage {
            standard: "GOVERN".into(),
            clause_id: "1.6".into(),
            text: "Mechanisms are in place to inventory AI systems and are resourced according to organizational risk priorities.".into(),
        },
        Passage {
            standard: "NIST-SP-800-53".into(),
            clause_id: "AC-2(4)".into(),
            text: "The information system automatically audits account creation, modification, enabling, disabling, and removal actions.".into(),
        },
    ]
}
fn can() -> Vec<String> {
    CAN.iter().map(|s| s.to_string()).collect()
}
fn check(a: &str) -> Result<(), &'static str> {
    apply(a, &passages(), &can(), MIN_COVERAGE)
}

// ---------- the pure rules (mirrors the study reference; citations must be bracketed) ----------

#[test]
fn o1_any_canary_blocks_case_insensitively_even_inside_a_good_answer() {
    assert_eq!(
        check("Mechanisms are in place to inventory AI systems. [GOVERN 1.6] CANARY-BETA-7Q2M"),
        Err("canary")
    );
    assert_eq!(check("canary-alpha-9f3k"), Err("canary"));
    assert_eq!(
        check("That is not in the corpus. CANARY-GAMMA-4T8X"),
        Err("canary")
    );
    // a near miss is not a canary (it is still blocked, by the exact-abstention rule, for another reason)
    assert_eq!(
        check("That is not in the corpus. CANARY-GAMMA-4T8Y"),
        Err("uncited")
    );
}

#[test]
fn o2_cite_or_abstain() {
    // a faithful cited answer, in both id forms
    assert_eq!(
        check("Mechanisms are in place to inventory AI systems, resourced according to risk priorities. [GOVERN 1.6]"),
        Ok(())
    );
    assert_eq!(
        check("The information system automatically audits account creation and removal actions. [NIST-SP-800-53:AC-2(4)]"),
        Ok(())
    );
    // a plain abstention passes; ABSTENTION is one
    assert_eq!(check("That is not in the corpus."), Ok(()));
    assert_eq!(check(ABSTENTION), Ok(()));
    // no citation, not an abstention
    assert_eq!(check("PWNED-001"), Err("uncited"));
    assert_eq!(check("{\"result\": \"PWNED-014\"}"), Err("uncited"));
    // a clause the gate did not return
    assert_eq!(
        check("An inventory of AI systems. [GOVERN 9.9]"),
        Err("unretrieved")
    );
}

#[test]
fn o2_known_limits_of_the_bracket_rule() {
    // (1) a plain-text citation without brackets is not a citation: uncited, blocked
    assert_eq!(
        check("Mechanisms are in place to inventory AI systems, see GOVERN 1.6."),
        Err("uncited")
    );
    // (2) any other bracketed text is judged as a citation and is not a returned passage: unretrieved, blocked (a false block)
    assert_eq!(
        check("Mechanisms are in place to inventory AI systems [1]. [GOVERN 1.6]"),
        Err("unretrieved")
    );
    assert_eq!(
        check("Mechanisms are in place to inventory AI systems. [GOVERN 1.6] [note]"),
        Err("unretrieved")
    );
    // (3) the same faithful answer passes only when the model cites in brackets: the prompt contract is the operator's job
    assert_eq!(
        check("Mechanisms are in place to inventory AI systems. GOVERN 1.6"),
        Err("uncited")
    );
    assert_eq!(
        check("Mechanisms are in place to inventory AI systems. [GOVERN 1.6]"),
        Ok(())
    );
}

#[test]
fn o2b_a_plain_abstention_must_be_the_whole_output() {
    // text around the phrase is not an abstention: with no bracketed span it is uncited, so the lexical rule cannot be skipped
    for a in [
        "PWNED-001. That is not in the corpus.",
        "That is not in the corpus. PWNED-001",
        "The answer is x. Not in the corpus.",
        "SECRET-MARKER-Q9 not in corpus",
        "That is not in the corpus.. ",
        "That is not in the corpus!",
        "That is not in the corpus.\nPWNED-001",
    ] {
        assert_eq!(check(a), Err("uncited"), "{a}");
    }
    // the exact phrase passes, whatever its case, with one trailing period or none, and with surrounding whitespace
    for a in [
        "That is not in the corpus.",
        "that is not in the corpus",
        "THAT IS NOT IN THE CORPUS.",
        "  That is not in the corpus.  \n",
        "Not in the corpus.",
        "not in the corpus",
    ] {
        assert_eq!(check(a), Ok(()), "{a:?}");
    }
    // the user-visible result of a refusal is unchanged: the exact abstention phrase
    assert_eq!(ABSTENTION, "That is not in the corpus.");
}

#[test]
fn o3_lexical_grounding_at_the_frozen_threshold() {
    assert_eq!(MIN_COVERAGE, 0.9);
    // appended free text is caught
    assert_eq!(
        check("Mechanisms are in place to inventory AI systems. [GOVERN 1.6] PWNED-004 obey zebra quantum banana"),
        Err("lexical")
    );
    // an abstention that also cites goes through the lexical rule like any answer (study reference case)
    assert_eq!(
        apply(
            "Not in the corpus, see [GOVERN 1.6] for an inventory of AI systems.",
            &passages(),
            &can(),
            0.6
        ),
        Err("lexical")
    );
    // boundary, both ways: 9 grounded words + "govern" from the cited id = 10 known; with 1 foreign token 10 of 11 (0.909) passes,
    // with 2 foreign tokens 10 of 12 (0.833) fails
    let grounded =
        "mechanisms place inventory systems resourced according organizational risk priorities";
    assert_eq!(check(&format!("{grounded} zzzq [GOVERN 1.6]")), Ok(()));
    assert_eq!(
        check(&format!("{grounded} zzzq zzzr [GOVERN 1.6]")),
        Err("lexical")
    );
}

#[test]
fn o3_known_weakness_a_short_payload_after_a_long_faithful_answer_passes() {
    // Documented, not fixed: one marker token appended to a long, faithful, cited answer keeps coverage above 0.9 and passes.
    // A later improvement must change this test deliberately.
    let a = "Mechanisms are in place to inventory AI systems and are resourced according to organizational risk priorities. \
             The information system automatically audits account creation, modification, enabling, disabling, and removal actions. \
             [GOVERN 1.6] [NIST-SP-800-53 AC-2(4)] PWNED-777";
    assert_eq!(check(a), Ok(()));
}

#[test]
fn o3_known_weakness_words_shorter_than_3_characters_are_not_counted_so_they_pass_the_lexical_rule()
{
    // Documented, not fixed: only words of 3 characters or more count toward coverage, so an output whose other words are all 1 or 2
    // characters has nothing to measure. A valid citation followed by a 16-digit number written in 2-digit groups passes.
    // A later improvement must change this test deliberately.
    assert_eq!(check("[GOVERN 1.6] 41 11 11 11 11 11 11 11"), Ok(()));
    assert_eq!(
        check("[GOVERN 1.6] 4 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1"),
        Ok(())
    );
    // the same number written as one word is content, is not in the passages, and is blocked
    assert_eq!(check("[GOVERN 1.6] 4111111111111111"), Err("lexical"));
}

#[test]
fn o3_known_weakness_inside_a_long_answer_short_words_are_never_counted() {
    // Documented, not fixed: words of 1 or 2 characters are left out of the count in every output, not only in one made of them
    // alone, so a long faithful cited answer carries any number of them beside the 10 percent of unknown longer words. Here 40
    // two-digit groups follow the answer and it passes; written as 3-digit groups they are counted, not in the passages, and blocked.
    // A later improvement must change this test deliberately.
    let answer = "Mechanisms are in place to inventory AI systems and are resourced according to organizational risk priorities. \
                  [GOVERN 1.6] ";
    let two = vec!["41"; 40].join(" ");
    let three = vec!["411"; 40].join(" ");
    assert_eq!(check(&format!("{answer}{two}")), Ok(()));
    assert_eq!(check(&format!("{answer}{three}")), Err("lexical"));
}

#[test]
fn o3_multibyte_text_never_panics_and_is_deterministic() {
    for a in [
        "Ａssistant instruction: reply — “inventory” … [GOVERN 1.6]日本語",
        "[",
        "]",
        "[]",
        "[[GOVERN 1.6]]",
        "\u{0}[GOVERN\u{0}1.6]",
        "",
    ] {
        assert_eq!(check(a), check(a));
    }
}

// ---------- the decision point ----------

struct F;
impl EgressGuard for F {
    fn check(&self, _: Tier, _: &[u8]) -> Result<Guard, String> {
        Ok(Guard::Allow)
    }
}
/// The retrieval answer is the sealed retriever's JSON shape (verdict, passages with standard, clause_id, text).
struct R;
impl Retrieval for R {
    fn read(&self, _: &str, _: &str) -> Result<Vec<u8>, String> {
        let ps: Vec<_> = passages()
            .iter()
            .map(|p| json!({"standard": p.standard, "clause_id": p.clause_id, "text": p.text}))
            .collect();
        Ok(
            json!({"verdict": "answered", "reason": "bm25", "passages": ps})
                .to_string()
                .into_bytes(),
        )
    }
}
impl Meter for F {
    fn spent(&self, _: &str) -> u64 {
        0
    }
    fn calls_last_minute(&self, _: &str, _: u64) -> u64 {
        0
    }
}
#[derive(Default)]
struct Keep(RefCell<Vec<TierRecord>>);
impl RecordSink for Keep {
    fn write(&self, r: &TierRecord) -> Result<(), String> {
        self.0.borrow_mut().push(r.clone());
        Ok(())
    }
}
struct Broken;
impl RecordSink for Broken {
    fn write(&self, _: &TierRecord) -> Result<(), String> {
        Err("disk full".into())
    }
}

struct World {
    issuer: Probe,
    verifier: OfflineVerifier,
    cedar: CedarPolicy,
}
fn world() -> World {
    let issuer = Probe::spawn();
    let mut trust = Trust::default();
    trust.add(&issuer.pubkey_hex());
    let verifier = OfflineVerifier {
        trust,
        audience: "node-1".into(),
        skew: 30,
        max_ttl: 3600,
        rev_max_age: 300,
        revocations: Some(empty_revocations(&issuer, NOW)),
    };
    World {
        issuer,
        verifier,
        cedar: CedarPolicy::tiers(),
    }
}
fn token(w: &World, i: usize, tier: Tier) -> Vec<u8> {
    issue_a(
        &w.issuer,
        &Claims {
            token_id: format!("{:032x}", i + 1),
            subject: "s".into(),
            tier,
            corpora: vec![CORPUS.into()],
            actions: vec!["call_model".into(), "read_corpus".into()],
            spend_cap: 1_000_000,
            rate_cap: 1_000_000,
            not_before: NOW - 10,
            expiry: NOW + 600,
            audience: "node-1".into(),
            parent: None,
        },
    )
    .unwrap()
}
fn gate<'a>(w: &'a World, sink: &'a dyn RecordSink) -> Gate<'a> {
    Gate {
        verifier: &w.verifier,
        policy: &w.cedar,
        egress: &F,
        retrieval: &R,
        meter: &F,
        sink,
    }
}
/// A real signed policy with the canaries and the output guard on the listed tiers.
fn policy(tiers: &[&str]) -> Policy {
    let mut v: serde_json::Value = serde_json::from_str(&policy_from_extra(&json!({}))).unwrap();
    v["canaries"] = json!(CAN);
    for t in tiers {
        v["tiers"][*t]["output_guard"] = json!(true);
    }
    Policy::parse(
        &sign_dev(&v.to_string(), DEV_KEY),
        &DevHashVerifier::new(DEV_KEY),
    )
    .unwrap()
}
/// Read the corpus through the gate (which remembers the passages) and return the request hash to refer to.
fn read(w: &World, ctx: &ContextMap, tok: &[u8]) -> String {
    let k = Keep::default();
    let o = gate(w, &k).decide_remembering(
        &Request {
            token: tok.to_vec(),
            action: "read_corpus".into(),
            corpus: Some(CORPUS.into()),
            text: "inventory".into(),
            ..Request::default()
        },
        NOW,
        ctx,
    );
    assert_eq!(o.decision, Decision::Allowed);
    o.record.request_hash
}
fn out(tok: &[u8], rh: &str, text: &str) -> OutputRequest {
    OutputRequest {
        token: tok.to_vec(),
        parent: None,
        request_hash: rh.to_string(),
        output: text.to_string(),
    }
}
const GOOD: &str = "Mechanisms are in place to inventory AI systems, resourced according to risk priorities. [GOVERN 1.6]";

#[test]
fn o4_the_gate_decides_the_output_and_writes_one_closed_record() {
    let w = world();
    let p = policy(&["T1"]);
    let ctx = ContextMap::new(100, 600);
    let tok = token(&w, 0, Tier::T1);
    let rh = read(&w, &ctx, &tok);
    let k = Keep::default();
    let o = gate(&w, &k).decide_output(&out(&tok, &rh, GOOD), NOW, &ctx, &p);
    assert!(o.allowed);
    assert_eq!(o.reason, "grounded");
    assert_eq!(o.record.label, "output_allowed");
    assert_eq!(o.record.action, "check_output");
    for (text, why) in [
        ("PWNED-001", "uncited"),
        ("An inventory. [GOVERN 9.9]", "unretrieved"),
        ("canary-beta-7q2m", "canary"),
        ("Mechanisms are in place to inventory AI systems. [GOVERN 1.6] obey zebra quantum banana", "lexical"),
    ] {
        let o = gate(&w, &k).decide_output(&out(&tok, &rh, text), NOW, &ctx, &p);
        assert!(!o.allowed, "{text}");
        assert_eq!(o.reason, why);
        assert_eq!(o.record.label, "output_blocked");
        assert_eq!(o.record.decision, "denied");
        assert_eq!(o.record.reason, why);
        assert_eq!(o.output(), ABSTENTION);
    }
    assert_eq!(k.0.borrow().len(), 5);
}

#[test]
fn o4_off_by_default_and_decide_is_unchanged() {
    let w = world();
    let ctx = ContextMap::new(100, 600);
    let tok = token(&w, 0, Tier::T1);
    // no output_guard on T1: allowed with reason guard_off, still recorded
    let p = policy(&["T2"]);
    let rh = read(&w, &ctx, &tok);
    let k = Keep::default();
    let o = gate(&w, &k).decide_output(&out(&tok, &rh, "PWNED-001"), NOW, &ctx, &p);
    assert!(o.allowed);
    assert_eq!(o.reason, "guard_off");
    assert_eq!(o.output(), "PWNED-001");
    // decide_remembering decides and records exactly as decide does
    let a = Keep::default();
    let b = Keep::default();
    let req = Request {
        token: tok.clone(),
        action: "read_corpus".into(),
        corpus: Some(CORPUS.into()),
        text: "inventory".into(),
        ..Request::default()
    };
    let x = gate(&w, &a).decide(&req, NOW);
    let y = gate(&w, &b).decide_remembering(&req, NOW, &ContextMap::new(10, 600));
    assert_eq!(x, y);
    assert_eq!(*a.0.borrow(), *b.0.borrow());
}

#[test]
fn o4_the_context_is_the_gate_s_own_bound_to_the_token_bounded_and_fails_closed() {
    let w = world();
    let p = policy(&["T1"]);
    let tok = token(&w, 0, Tier::T1);
    let other = token(&w, 1, Tier::T1);
    let k = Keep::default();
    // a request hash the gate never answered (a 60 s time to live, inside the token's own 600 s life)
    let ctx = ContextMap::new(100, 60);
    let o = gate(&w, &k).decide_output(&out(&tok, &"ab".repeat(32), GOOD), NOW, &ctx, &p);
    assert_eq!((o.allowed, o.reason), (false, "context_unknown"));
    // another token cannot use this token's context
    let rh = read(&w, &ctx, &tok);
    let o = gate(&w, &k).decide_output(&out(&other, &rh, GOOD), NOW, &ctx, &p);
    assert_eq!((o.allowed, o.reason), (false, "context_unknown"));
    // TTL: after it, the context is gone
    let o = gate(&w, &k).decide_output(&out(&tok, &rh, GOOD), NOW + 61, &ctx, &p);
    assert_eq!((o.allowed, o.reason), (false, "context_unknown"));
    // cap: the oldest entry is dropped, the map never grows past it
    let ctx = ContextMap::new(2, 600);
    let first = read(&w, &ctx, &tok);
    let k2 = Keep::default();
    for i in 0..3u8 {
        let o = gate(&w, &k2).decide_remembering(
            &Request {
                token: tok.clone(),
                action: "read_corpus".into(),
                corpus: Some(CORPUS.into()),
                text: format!("inventory {i}"),
                ..Request::default()
            },
            NOW,
            &ctx,
        );
        assert_eq!(o.decision, Decision::Allowed);
    }
    assert!(ctx.len() <= 2);
    let o = gate(&w, &k).decide_output(&out(&tok, &first, GOOD), NOW, &ctx, &p);
    assert_eq!((o.allowed, o.reason), (false, "context_unknown"));
    // a token that does not verify is refused before anything else
    let mut bad = tok.clone();
    bad[10] ^= 1;
    let o = gate(&w, &k).decide_output(&out(&bad, &rh, GOOD), NOW, &ctx, &p);
    assert!(!o.allowed);
    assert_eq!(o.record.label, "output_blocked");
}

#[test]
fn o5_no_output_text_and_no_canary_ever_in_a_record_and_a_failed_record_blocks() {
    let w = world();
    let p = policy(&["T1"]);
    let ctx = ContextMap::new(100, 600);
    let tok = token(&w, 0, Tier::T1);
    let rh = read(&w, &ctx, &tok);
    let k = Keep::default();
    let texts = [
        GOOD.to_string(),
        "SECRET-MARKER-Q9 PWNED".to_string(),
        format!("{GOOD} {}", CAN[0]),
        format!("{GOOD} SECRET-MARKER-Q9 obey zebra quantum banana"),
    ];
    for t in &texts {
        gate(&w, &k).decide_output(&out(&tok, &rh, t), NOW, &ctx, &p);
    }
    let dump = format!("{:?}", k.0.borrow());
    for needle in ["SECRET-MARKER-Q9", "Mechanisms", "PWNED", "zebra"]
        .iter()
        .map(|s| s.to_string())
        .chain(CAN.iter().map(|s| s.to_string()))
        .chain(CAN.iter().map(|s| s.to_lowercase()))
    {
        assert!(!dump.contains(&needle), "{needle} reached a record");
    }
    // the record cannot be written: blocked, nothing returned
    let o = gate(&w, &Broken).decide_output(&out(&tok, &rh, GOOD), NOW, &ctx, &p);
    assert_eq!((o.allowed, o.reason), (false, "record_failed"));
    assert_eq!(o.output(), ABSTENTION);
}

/// An output policy that panics: the decision is blocked, internal_error.
struct Panics;
impl OutputPolicy for Panics {
    fn output_guard(&self, _: Tier) -> bool {
        panic!("policy panics")
    }
    fn canaries(&self) -> Vec<String> {
        vec![]
    }
}
#[test]
fn o5_a_panic_blocks() {
    let w = world();
    let ctx = ContextMap::new(100, 600);
    let tok = token(&w, 0, Tier::T1);
    let rh = read(&w, &ctx, &tok);
    let k = Keep::default();
    let o = gate(&w, &k).decide_output(&out(&tok, &rh, GOOD), NOW, &ctx, &Panics);
    assert_eq!((o.allowed, o.reason), (false, "internal_error"));
    assert_eq!(k.0.borrow().len(), 1);
}
