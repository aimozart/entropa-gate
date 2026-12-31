# Independent generator for crates/approvals/tests/vectors/approval_v3.json: written from the text of docs/ARCHITECTURE-APPROVALS.md
# (json + a plain BLAKE3) before the Rust code, not from it.
#   python3 -I -B docs/evidence/approval-v3-gen-vectors.py          prints the version 3 vectors
#   python3 -I -B docs/evidence/approval-v3-gen-vectors.py --check  exits 1 unless the file is exactly what this script prints
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from blake3_pure import hexdigest as b3  # noqa: E402

V3 = os.path.join(os.path.dirname(os.path.dirname(HERE)), "crates/approvals/tests/vectors/approval_v3.json")

A, B, C = "0123456789abcdef", "fedcba9876543210", "00ff00ff00ff00ff"
SH = b3(b"subject-1")
BH = b3(b"chat-ref-1")
TS = 1700000000
# a node's public key: 1952 bytes, an ML-DSA-65 public key's length
NODE = b3(b"entropa-approval-node-v1\x00" + bytes(i % 251 for i in range(1952)))


def framed(*parts):
    """Each part: its length as 4 bytes, big-endian, then its bytes."""
    return b"".join(len(p.encode()).to_bytes(4, "big") + p.encode() for p in parts)


def request_id(actor, action_class, subject, ts, node, lifetime, label):
    return b3(framed("entropa-approval-request-id-v3", actor, action_class, subject, str(ts), node, str(lifetime), label))


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def case(kind, event):
    c = canon({"v": 3, "type": kind, **event})
    b = c.encode()
    return {"kind": kind, "canonical": c,
            "digest_hex": b3(b"entropa-approval-v3\x00" + len(b).to_bytes(4, "big") + b)}


def request(why, actor=A, action_class="delete", subject=SH, ts=TS, node=NODE, lifetime=86400, label="stage:S3b"):
    rid = request_id(actor, action_class, subject, ts, node, lifetime, label)
    return {"why": why, **case("request", {"request_id": rid, "actor": actor, "ts": ts, "action_class": action_class,
                                          "subject_hash": subject, "subject_ref": label, "valid_for_secs": lifetime,
                                          "node": node}), "request_id": rid}


def v3():
    first = request("the first question")
    # each one differs from the first in one field, or has a character on the other side of a border
    others = [
        request("another lifetime", lifetime=60),
        request("another label", label="stage:S3c"),
        request("another requester", actor=B),
        request("another class", action_class="spend"),
        request("another subject", subject=BH),
        request("another time", ts=TS + 1),
        request("another node", node=SH),
        request("the shortest lifetime and a label that begins with a digit", lifetime=60, label="0a"),
        request("the digit on the other side", lifetime=600, label="a"),
        request("the time 0 and the longest lifetime", ts=0, lifetime=604800),
        request("the longest label", label="a" * 64),
    ]
    rid = first["request_id"]
    answers = [
        case("approve", {"request_id": rid, "actor": B, "ts": TS + 100, "on_behalf_of": C, "basis_hash": BH}),
        case("approve", {"request_id": rid, "actor": B, "ts": TS + 100}),
        case("deny", {"request_id": rid, "actor": B, "ts": TS + 200, "reason_code": "too_risky"}),
        case("consume", {"request_id": rid, "actor": A, "ts": TS + 300}),
    ]
    return json.dumps({"format": "entropa approval events v3 (docs/ARCHITECTURE-APPROVALS.md sections 3 and 4)",
                       "generated_by": "independent Python script (json + a plain BLAKE3), not by the Rust code",
                       "requests": [first] + others, "answers": answers}, indent=1) + "\n"


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        if not os.path.exists(V3) or open(V3).read() != v3():
            print("approval_v3.json is not what this script prints")
            sys.exit(1)
        print("approval vectors: v3 matches")
    else:
        sys.stdout.write(v3())
