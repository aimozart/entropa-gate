# Independent generator for crates/approvals/tests/vectors/approval_v2.json (json + a plain BLAKE3, not the Rust code).
#   python3 -I docs/evidence/a6-gen-vectors.py          prints the v2 vectors
#   python3 -I docs/evidence/a6-gen-vectors.py --check  exits 1 unless the plain BLAKE3 reproduces every hash in
#                                                       approval_v1.json (made with the blake3 package) and the v2 file
#                                                       is exactly what this script prints
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from blake3_pure import hexdigest as b3  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(HERE))
V1 = os.path.join(ROOT, "crates/approvals/tests/vectors/approval_v1.json")
V2 = os.path.join(ROOT, "crates/approvals/tests/vectors/approval_v2.json")

A, B, C = "0123456789abcdef", "fedcba9876543210", "00ff00ff00ff00ff"
SH = b3(b"subject-1")
BH = b3(b"chat-ref-1")
TS = 1700000000


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(c, version):
    b = c.encode()
    return b3(b"entropa-approval-v%d\x00" % version + len(b).to_bytes(4, "big") + b)


def check_v1():
    """Every hash in the v1 file, recomputed here: the subject and basis hashes, the request id and each digest."""
    v = json.load(open(V1))
    bad = []
    rid1 = b3(b"entropa-approval-request-id-v1\x00" + A.encode() + b"\x00delete\x00" + SH.encode() + b"\x00" + str(TS).encode())
    if rid1 != v["request_id"]:
        bad.append("request_id")
    for i, c in enumerate(v["cases"]):
        p = c["params"]
        if p.get("subject_hash", SH) != SH:
            bad.append(f"case {i} subject_hash")
        if p.get("basis_hash") not in (None, BH):
            bad.append(f"case {i} basis_hash")
        if json.loads(c["canonical"])["request_id"] != rid1:
            bad.append(f"case {i} canonical request_id")
        if digest(c["canonical"], 1) != c["digest_hex"]:
            bad.append(f"case {i} digest")
    return bad


# the node's public key in the vectors: 1952 bytes (an ML-DSA-65 public key's length), so the node id spans two chunks
NODE_KEY = bytes(i % 251 for i in range(1952))
NODE = b3(b"entropa-approval-node-v1\x00" + NODE_KEY)
RID = b3(b"entropa-approval-request-id-v2\x00" + A.encode() + b"\x00delete\x00" + SH.encode() + b"\x00" + str(TS).encode()
         + b"\x00" + NODE.encode())


def v2():
    cases = []

    def add(kind, params, obj):
        c = canon(obj)
        cases.append({"kind": kind, "params": params, "canonical": c, "digest_hex": digest(c, 2)})

    add("request", {"actor": A, "ts": TS, "action_class": "delete", "subject_hash": SH, "subject_ref": "stage:S3b",
                    "valid_for_secs": 86400, "node": NODE},
        {"v": 2, "type": "request", "request_id": RID, "actor": A, "ts": TS, "action_class": "delete",
         "subject_hash": SH, "subject_ref": "stage:S3b", "valid_for_secs": 86400, "node": NODE})
    add("approve", {"actor": B, "ts": TS + 100, "request_id": RID, "on_behalf_of": C, "basis_hash": BH},
        {"v": 2, "type": "approve", "request_id": RID, "actor": B, "ts": TS + 100, "on_behalf_of": C, "basis_hash": BH})
    add("approve", {"actor": B, "ts": TS + 100, "request_id": RID, "on_behalf_of": None, "basis_hash": None},
        {"v": 2, "type": "approve", "request_id": RID, "actor": B, "ts": TS + 100})
    add("deny", {"actor": B, "ts": TS + 200, "request_id": RID, "reason": "too_risky", "on_behalf_of": None,
                 "basis_hash": None},
        {"v": 2, "type": "deny", "request_id": RID, "actor": B, "ts": TS + 200, "reason_code": "too_risky"})
    add("consume", {"actor": A, "ts": TS + 300, "request_id": RID},
        {"v": 2, "type": "consume", "request_id": RID, "actor": A, "ts": TS + 300})
    return json.dumps({"format": "entropa approval events v2 (docs/ARCHITECTURE-APPROVALS.md sections 3 and 4)",
                       "generated_by": "independent Python script (json + a plain BLAKE3), not by the Rust code",
                       "node_key_hex": NODE_KEY.hex(), "node": NODE, "request_id": RID, "cases": cases}, indent=1) + "\n"


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        bad = check_v1()
        if bad:
            print("the plain BLAKE3 does not reproduce approval_v1.json: " + ", ".join(bad))
            sys.exit(1)
        if not os.path.exists(V2) or open(V2).read() != v2():
            print("approval_v2.json is not what this script prints")
            sys.exit(1)
        print("approval vectors: v1 reproduced, v2 matches")
    else:
        sys.stdout.write(v2())
