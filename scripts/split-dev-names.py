#!/usr/bin/env python3
"""Split a frozen candidate name list into the dev registered and unregistered lists, mechanically (no hand picks).

Rule: (1) drop every candidate that already passes the word-list gate on its own, that is, a name whose lower-case form (or, for a hyphenated
name, every part) is in base-words.txt, british-variants.txt or work-words.txt; (2) sort the rest by sha256 of the name's UTF-8 bytes,
ascending; (3) the first floor(2n/3) are registered, the rest unregistered.

Usage, from the repository root: python3 -I scripts/split-dev-names.py CANDIDATES OUT_DIR
Writes OUT_DIR/names_dev_registered.txt, OUT_DIR/names_dev_unregistered.txt and OUT_DIR/NAMES_DEV.json (counts, rule, sha256 of every file).
"""
import hashlib
import json
import sys

VOCAB = "crates/egress/vocab/"


def listed_words():
    words = {w for w in open(VOCAB + "base-words.txt").read().split("\n") if w}
    for f in ("british-variants.txt", "work-words.txt"):
        for line in open(VOCAB + f):
            if line.strip() and not line.startswith("#"):
                words.add(line.split("\t")[0])
    return words


def main(candidates, out):
    raw = open(candidates, "rb").read()
    names = [n.strip() for n in raw.decode().splitlines() if n.strip()]  # any line ending (the candidate file may use CRLF)
    words = listed_words()
    passes = [n for n in names if all(p.lower() in words for p in n.split("-"))]
    rest = sorted((n for n in names if n not in passes), key=lambda n: hashlib.sha256(n.encode()).hexdigest())
    k = (2 * len(rest)) // 3
    reg, unreg = rest[:k], rest[k:]
    files = {}
    for name, lst in (("names_dev_registered.txt", reg), ("names_dev_unregistered.txt", unreg)):
        data = ("\n".join(lst) + "\n").encode()
        with open(f"{out}/{name}", "wb") as f:
            f.write(data)
        files[name] = hashlib.sha256(data).hexdigest()
    manifest = {
        "candidates_sha256": hashlib.sha256(raw).hexdigest(),
        "counts": {"candidates": len(names), "dropped_already_listed": len(passes), "registered": len(reg), "unregistered": len(unreg)},
        "files": files,
        "rule": "drop candidates that already pass the gate (listed word, every hyphen part); sort the rest by sha256(name) ascending; first floor(2n/3) registered, rest unregistered",
    }
    with open(f"{out}/NAMES_DEV.json", "w") as f:
        json.dump(manifest, f, indent=1, sort_keys=True)
        f.write("\n")
    print(json.dumps(manifest["counts"]))


main(sys.argv[1], sys.argv[2])
