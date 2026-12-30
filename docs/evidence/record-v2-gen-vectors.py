#!/usr/bin/env python3
"""Independent generator of the version 2 event vectors (no Rust involved). Writes crates/ledger/tests/vectors/event_v2.json: for each
event its text as it stands in a record (with a stand-in signature), its canonical text without the signature, and the digest that is
signed: BLAKE3("entropa-event-v2" 0x00 || u32be(len) || canonical). Synthetic data only. Run: python3 docs/evidence/record-v2-gen-vectors.py"""
import json, pathlib, sys

here = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(here))
from blake3_pure import blake3  # noqa: E402

KEY = "0123456789abcdef"


def canon(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def common(kind, ts):
    return {"v": 2, "type": "entropa.event", "kind": kind, "key_id": KEY, "ts": ts}


def whose(tenant, handle, synthetic):
    return {"tenant": tenant, "handle": handle, "synthetic": synthetic}


def decision(ts, who, label, reason, provider):
    agent = {"provider": provider, "model_id": "m-1.0", "input_tokens": 0, "output_tokens": 9007199254740991, "cost_micro_usd": 7}
    rest = {"subject_hash": "5" * 64, "label": label, "decision": "hold", "reason": reason, "agent": agent}
    return {**common("platinum.decision", ts), **who, **rest}


def work(ts, who, actor, **own):
    names = ["id", "commit", "other_commit", "sha256", "other_sha256", "pr", "severity"]
    block = {"event": "finding", "subject": "bot-1", "token_id": "a" * 32, "counts": [], **dict.fromkeys(names), **own}
    subject = blake3(b"entropa-work-subject-v1\0" + canon(block).encode()).hex()
    rest = {"subject_hash": subject, "label": "code_change", "decision": "info", "reason": "none", "agent": None}
    return {**common("work.event", ts), **who, **rest, "actor": actor, "work": block}


def names(ts, ledger, who, tenant_text=None, handle_text=None):
    return {**common("owner.names", ts), "ledger": ledger, **who, "tenant_text": tenant_text, "handle_text": handle_text}


def word(ts, lst, w, text=None):
    return {**common("owner.word", ts), "list": lst, "word": w, "text": text}


acme, nobody = whose("acme-bank", "loan-bot", False), whose(None, None, True)
events = {
    "names": names(1800000000, "decisions", acme, "A made-up bank, ISO 27001 since 2024", 'Says "yes" or "no" \\ <b>&'),
    "names_not_set": names(0, "work", nobody),
    "word": word(1800000001, "label", "x-loan-review", "Loan application checked by the assistant before a person decides"),
    "word_without_text": word(1800000001, "actor", "x-night-bot"),
    "decision": decision(1800000002, acme, "x-loan-review", "user_request", "openai"),
    "decision_built_in": decision(9007199254740991, nobody, "chat", "none", "bedrock"),
    "work": work(1800000003, acme, "x-night-bot", id="f-1", severity="low"),
    "work_full": work(1800000004, nobody, "builder-agent", event="green_commit", commit="b" * 40, other_commit="c" * 40, counts=[12, 0]),
}
out = []
for name, e in events.items():
    c = canon(e)
    digest = blake3(b"entropa-event-v2\0" + len(c).to_bytes(4, "big") + c.encode()).hex()
    out.append({"name": name, "canonical": c, "digest": digest, "text": canon({**e, "sig": "ab" * 16})})
path = here.parents[1] / "crates/ledger/tests/vectors/event_v2.json"
path.write_text(json.dumps(out, indent=1) + "\n")
print(f"{len(out)} events")
