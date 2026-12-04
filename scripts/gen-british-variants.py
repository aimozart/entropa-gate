#!/usr/bin/env python3
"""Derive British spellings from the pinned American word list by a closed set of rules, and write crates/egress/vocab/british-variants.txt.

Every output line is: variant <TAB> source word <TAB> rule. A variant is written only if its source is in base-words.txt and the variant is not.
No download, no other word source. Run from the repository root: python3 -I scripts/gen-british-variants.py
"""
import re

BASE = "crates/egress/vocab/base-words.txt"
OUT = "crates/egress/vocab/british-variants.txt"

words = {w for w in open(BASE).read().split("\n") if w}
out = {}


def add(variant, source, rule):
    if source in words and variant not in words and variant != source and re.fullmatch(r"[a-z]{1,24}", variant):
        out.setdefault(variant, (source, rule))


# R1 -ize -> -ise, -ization -> -isation (not the words where -ize is part of the root)
IZE_KEEP = ("size", "prize", "seize", "maize", "baize", "capsiz")
for w in words:
    if any(k in w for k in IZE_KEEP):
        continue
    m = re.fullmatch(r"(.{3,})iz(e|es|ed|ing|ation|ations|er|ers)", w)
    if m:
        add(m.group(1) + "is" + m.group(2), w, "R1 ize>ise")

# R2 -yze -> -yse
for w in words:
    m = re.fullmatch(r"(.+)yz(e|es|ed|ing|er|ers)", w)
    if m:
        add(m.group(1) + "ys" + m.group(2), w, "R2 yze>yse")

# R3 -or -> -our on a closed list of stems, at the start of the word or after a listed prefix, and not before endings that keep -or in
# British spelling (-ous, -ious, -ize, -if..., -ist, -ar..., -at..., -ado: humorous, honorary, laboratory, coloration, odoriferous, colorado)
OUR = ["color", "flavor", "behavior", "humor", "labor", "neighbor", "honor", "rumor", "vapor", "vigor", "rigor", "armor", "harbor",
       "clamor", "parlor", "savor", "candor", "ardor", "fervor", "splendor", "valor", "endeavor", "favor", "odor", "demeanor", "savior"]
OUR_PREFIXES = ("", "un", "dis", "mis", "re", "ill", "well", "out", "over", "under", "fore")
for w in words:
    for s in OUR:
        i = w.find(s)
        if i < 0 or w[:i] not in OUR_PREFIXES:
            continue
        rest = w[i + len(s):]
        if rest.startswith(("ous", "ious", "iz", "is", "if", "ist", "ar", "at", "ado")):
            continue
        add(w[:i] + s[:-2] + "our" + rest, w, "R3 or>our")

# R4 -er -> -re on a closed list of stems (whole word or with -s, -ed, -ing)
RE = ["center", "theater", "liter", "fiber", "caliber", "saber", "somber", "specter", "luster", "meager", "meter", "sepulcher", "miter"]
for s in RE:
    stem = s[:-2]
    forms = [("", "re"), ("s", "res")]
    if s in ("center", "miter"):  # only these take -red/-ring in British spelling (metered stays metered)
        forms += [("ed", "red"), ("ing", "ring")]
    for a, b in forms:
        add(stem + b, s[:-2] + "er" + a, "R4 er>re")

# R5 -og -> -ogue on a closed list of stems
for s in ["catalog", "dialog", "analog", "monolog", "prolog", "epilog"]:
    for a, b in [("", "ue"), ("s", "ues"), ("ed", "ued"), ("ing", "uing")]:
        add(s + b, s + a, "R5 og>ogue")

# R6 -ense -> -ence (nouns)
for s in ["defense", "offense", "license", "pretense"]:
    for a in ["", "s"]:
        add(s[:-3] + "nce" + a, s + a, "R6 ense>ence")

# R7 doubled l before -ed, -ing, -er on a closed list of stems
LL = ["travel", "cancel", "label", "model", "fuel", "signal", "total", "level", "channel", "counsel", "dial", "equal", "marvel", "panel",
      "quarrel", "rival", "tunnel", "jewel", "shovel", "pedal", "enamel", "libel", "duel", "funnel", "grovel", "snorkel", "tassel"]
for s in LL:
    for a in ["ed", "ing", "er", "ers"]:
        add(s + "l" + a, s + a, "R7 l>ll")

# R8 single pairs (with -s and other listed forms)
PAIRS = [("program", "programme"), ("programs", "programmes"), ("tire", "tyre"), ("tires", "tyres"), ("gray", "grey"), ("grays", "greys"),
         ("grayish", "greyish"), ("mold", "mould"), ("molds", "moulds"), ("moldy", "mouldy"), ("plow", "plough"), ("plows", "ploughs"),
         ("aluminum", "aluminium"), ("check", "cheque"), ("checks", "cheques"), ("pajamas", "pyjamas"), ("curb", "kerb"),
         ("enroll", "enrol"), ("enrollment", "enrolment"), ("fulfill", "fulfil"), ("fulfillment", "fulfilment"), ("skillful", "skilful"),
         ("installment", "instalment"), ("judgment", "judgement"), ("acknowledgment", "acknowledgement"), ("aging", "ageing"),
         ("artifact", "artefact"), ("cozy", "cosy"), ("mustache", "moustache"), ("practice", "practise"), ("practiced", "practised"),
         ("practicing", "practising"), ("inquiry", "enquiry"), ("inquiries", "enquiries"), ("inquire", "enquire"), ("inquired", "enquired")]
for a, b in PAIRS:
    add(b, a, "R8 pair")

with open(OUT, "w") as f:
    f.write("# British spellings derived by rule from base-words.txt by scripts/gen-british-variants.py (variant, source word, rule).\n")
    f.write("# Generated; reviewed by reading. Do not edit by hand: change the script and run it again.\n")
    for v in sorted(out):
        s, r = out[v]
        f.write(f"{v}\t{s}\t{r}\n")
print(len(out), "variants")
