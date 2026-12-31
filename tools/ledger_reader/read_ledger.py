#!/usr/bin/env python3
"""An independent reader of a ledger of AI decisions or of work events, with version 1 and version 2 records. It shares no code with the
Rust programs and needs nothing but Python 3: BLAKE3 and the ML-DSA-65 verification beside it are written from their specifications.
It opens the ledger read-only and checks what `entropa-gate verify` and `entropa-gate work verify` check. It is a second opinion for a
test, not a replacement: it is slow (some sixty records a second) and does not wait for a writer. One check of the signatures, the size of
the numbers in z, is not covered by a test; mldsa65_verify.py says why.

Run: python3 read_ledger.py LEDGER_FOLDER decisions|work PUBLIC_KEY_HEX_OR_FILE
Prints `OK records=N checkpoints=N` and then what it read, what it checked and what it did not (exit 0), or `REFUSED ...` with the first fault
or what could not be read
(exit 1; nothing after it was looked at); exit 2 for wrong arguments.
With `--many` alone it reads lines of the three arguments from standard input, parted by tabs, and prints the first line for each."""
import collections, functools, json, os, pathlib, re, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from blake3_pure import blake3  # noqa: E402
from mldsa65_verify import PublicKey  # noqa: E402

public_key = functools.lru_cache(maxsize=8)(PublicKey)


@functools.lru_cache(maxsize=1024)
def verifies(key, message, sig):
    """The same three always give the same answer: `--many` over ledgers that share records asks once."""
    return key.verifies(message, sig)


MAX_INT = 2**53 - 1
MAX_EVENT = 16 * 1024
MAX_RECORD = 64 * 1024
MAX_CHECKPOINT_LINE = 32 * 1024


class Refused(Exception):
    pass


def need(ok, why):
    if not ok:
        raise Refused(why)


# ---- small forms

def is_int(x):
    return type(x) is int and 0 <= x <= MAX_INT


def fits(pattern):
    r = re.compile(pattern)
    return lambda x: type(x) is str and r.fullmatch(x) is not None


def hex_of(n):
    return fits("[0-9a-f]{%d}" % n)


def one_of(words):
    return lambda x: type(x) is str and x in words


def is_(value):
    return lambda x: type(x) is type(value) and x == value


def maybe(rule):
    return lambda x: x is None or rule(x)


def canon(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def no_twice(pairs):
    out = dict(pairs)
    need(len(out) == len(pairs), "a key stands twice")
    return out


def parse(text):
    try:
        return json.loads(text, object_pairs_hook=no_twice)
    except (ValueError, RecursionError):
        raise Refused("not JSON")


def shape(x, rules, where):
    """`x` has exactly the keys of `rules`, each value in its form."""
    need(type(x) is dict and x.keys() == rules.keys(), f"{where}: not exactly its fields")
    for k, rule in rules.items():
        need(rule(x[k]), f"{where}.{k}: not in its form")


# ---- words

LABELS_2 = set("""nl_query ml_score rag_answer chat summary content_draft classification extraction translation recommendation moderation
document_review image_analysis code_generation code_review tool_call agent_action""".split())
REASONS_BOTH = """none policy_deny gate_pending gate_denied human_required within_limits needs_review cited_receipts guard_passed
guard_refused injection_suspected check_passed check_failed""".split()
REASONS_2 = set(REASONS_BOTH) | set("user_request cost_limit rate_limit low_confidence sensitive_data out_of_scope model_error timeout".split())
PROVIDERS_1 = set("bedrock vertex fake local sparkml azure".split())
PROVIDERS_2 = PROVIDERS_1 | set("openai anthropic google cohere mistral ollama groq xai deepseek huggingface openrouter".split())
ACTORS_2 = set("""human-principal orchestrator-agent builder-agent operator-agent critic-agent contestor-agent observer-agent
scheduler-agent""".split())
BUILT_IN = {"label": LABELS_2, "reason": REASONS_2, "provider": PROVIDERS_2, "actor": ACTORS_2}
LISTS_OF = {"decisions": {"label", "reason", "provider"}, "work": {"actor"}}
NOT_A_NAME = set("""null none true false undefined unset unknown not-set not-recorded version-1 synthetic verified checked""".split())

TENANTS_1 = {"entropa", "bigironbank", "hippagrchealthcare"}
HANDLES_1 = ACTORS_2 | set("""log-signer generator witness-azure cosigner-aws-kms agent-entropa agent-bigironbank
agent-hippagrchealthcare""".split())
LABELS_1 = set("""fraud_screen case_review audit_question actor_registered nl_query ml_score rag_answer bronze silver gold platinum rls_test
masking_check k_anonymity canary_scan identifier_range secret_scan ci_tests table_read deploy rollback schema_change key_rotation
policy_approved code_change council_session council_packet council_finding council_rebuttal council_decision claims_triage policy_verdict
approval_requested approval_denied case_outcome crypto_inventory log_integrity_check corpus_version retrieval_record
prereg_committed""".split())
REASONS_1 = set(REASONS_BOTH) | {"council_accepted", "council_rejected", "council_deferred", "council_no_quorum"}
DECISIONS = set("allow deny hold escalate release info".split())

DASHED = "[a-z0-9]+(?:-[a-z0-9]+)*"
dashed = fits(DASHED)


def owner_name(x):
    return dashed(x) and len(x) <= 32 and not x.startswith("x-") and x not in NOT_A_NAME


def own_word(x):
    return type(x) is str and x.startswith("x-") and dashed(x[2:]) and len(x) <= 34


def description(x):
    return (type(x) is str and 1 <= len(x) <= 200 and all(" " <= c <= "~" and c != "@" for c in x) and x == x.strip(" ")
            and "  " not in x and re.search("[0-9]{6}", x) is None)


def word_of(lst):
    return lambda x: one_of(BUILT_IN[lst])(x) or own_word(x)


# ---- events

work_name = fits("[a-z0-9._-]{1,64}")
WORK = {
    "event": lambda x: type(x) is str, "subject": work_name, "token_id": hex_of(32), "id": maybe(work_name),
    "commit": maybe(hex_of(40)), "other_commit": maybe(hex_of(40)), "sha256": maybe(hex_of(64)), "other_sha256": maybe(hex_of(64)),
    "pr": maybe(lambda x: is_int(x) and x > 0), "counts": lambda x: type(x) is list and all(is_int(n) for n in x),
    "severity": maybe(one_of({"low", "medium", "high"})),
}
# the fields each event must have, those it may have, and how many counts; every other field is null
WORK_EVENTS = {
    "stage_accepted": ("id commit", "", 0), "pr_opened": ("commit pr", "", 0), "pr_merged": ("commit pr", "", 0),
    "site_released": ("commit sha256", "", 0), "red_commit": ("commit sha256", "", 2), "green_commit": ("commit other_commit", "", 2),
    "test_run": ("commit sha256", "", 3), "sealed_run": ("commit sha256 other_sha256", "", 0),
    "finding": ("id severity", "commit sha256", 0),
}


def work_block(w):
    shape(w, WORK, "work")
    need(w["event"] in WORK_EVENTS, "work.event: unknown")
    must, may, counts = WORK_EVENTS[w["event"]]
    for k in "id commit other_commit sha256 other_sha256 pr severity".split():
        if k in must.split():
            need(w[k] is not None, f"work.{k}: required")
        elif k not in may.split():
            need(w[k] is None, f"work.{k}: not for this event")
    n = w["counts"]
    need(len(n) == counts, "work.counts: wrong number")
    need(w["event"] != "red_commit" or 0 < n[0] <= n[1], "work.counts: a red commit without a failing test")
    need(w["event"] != "green_commit" or n[1] == 0, "work.counts: a green commit with a failing test")


def agent(providers):
    rules = {"provider": providers, "model_id": fits("[A-Za-z0-9._:/-]{1,64}"), "input_tokens": is_int, "output_tokens": is_int,
             "cost_micro_usd": is_int}

    def check(x):
        shape(x, rules, "agent")
        return True
    return check


def signature_form(x):
    return type(x) is str and 2 <= len(x) <= 8192 and len(x) % 2 == 0 and fits("[0-9a-f]*")(x)


def is_work(x):
    work_block(x)
    return True


def event_1(e, kind):
    rules = {
        "v": is_(1), "type": is_("explorer.event"), "synthetic": is_(True), "kind": is_(kind), "tenant": one_of(TENANTS_1),
        "key_id": hex_of(16), "handle": one_of(HANDLES_1), "ts": is_int, "subject_hash": hex_of(64), "label": one_of(LABELS_1),
        "decision": one_of(DECISIONS), "reason": one_of(REASONS_1), "approval_ref": maybe(hex_of(64)),
        "agent": maybe(agent(one_of(PROVIDERS_1))), "role": is_(None), "attested_by": is_(None), "pubkey_fingerprint": is_(None),
        "sig": signature_form,
    }
    if kind == "work.event":
        rules["work"] = is_work
    shape(e, rules, "event")


COMMON_2 = {"v": is_(2), "type": is_("entropa.event"), "kind": lambda x: type(x) is str, "key_id": hex_of(16), "ts": is_int, "sig": signature_form}
WHOSE = {"tenant": maybe(owner_name), "handle": maybe(owner_name), "synthetic": lambda x: type(x) is bool}


def event_2(e):
    kind = e.get("kind")
    if kind == "platinum.decision":
        shape(e, {**COMMON_2, **WHOSE, "subject_hash": hex_of(64), "label": word_of("label"), "decision": one_of(DECISIONS),
                  "reason": word_of("reason"), "agent": agent(word_of("provider"))}, "event")
    elif kind == "work.event":
        shape(e, {**COMMON_2, **WHOSE, "subject_hash": hex_of(64), "label": is_("code_change"), "decision": is_("info"),
                  "reason": is_("none"), "agent": is_(None), "actor": word_of("actor"), "work": is_work}, "event")
        subject = blake3(b"entropa-work-subject-v1\0" + canon(e["work"]).encode()).hex()
        need(e["subject_hash"] == subject, "event.subject_hash: not that of the work block")
    elif kind == "owner.names":
        shape(e, {**COMMON_2, **WHOSE, "ledger": one_of(LISTS_OF), "tenant_text": maybe(description), "handle_text": maybe(description)}, "event")
        for k in ("tenant", "handle"):
            need(e[k] is not None or e[k + "_text"] is None, "a description without its name")
    elif kind == "owner.word":
        shape(e, {**COMMON_2, "list": one_of(BUILT_IN), "word": own_word, "text": maybe(description)}, "event")
    else:
        raise Refused("event.kind: unknown")


# ---- the rules over a whole ledger

class Owner:
    def __init__(self, ledger):
        self.ledger, self.names, self.times, self.words, self.done = ledger, None, 0, {}, set()

    def take(self, e):
        if e["kind"] == "work.event":
            one = e["actor" if e["v"] == 2 else "handle"], e["ts"], canon(e["work"])
            need(one not in self.done, "the same work event twice")
            self.done.add(one)
        if e["v"] == 1:
            need(self.names is None, "a version 1 record after a version 2 record")
            return
        if e["kind"] == "owner.names":
            need(e["ledger"] == self.ledger, "names for another ledger")
            self.times += 1
            need(self.times <= 8, "names set too often")
            self.names = e
            return
        need(self.names is not None, "a version 2 record before the names")
        if e["kind"] == "owner.word":
            lst = e["list"]
            need(lst in LISTS_OF[self.ledger], "a word for a list this ledger does not have")
            key = (lst, e["word"])
            self.words[key] = self.words.get(key, 0) + 1
            need(self.words[key] <= 4, "a word defined too often")
            need(sum(1 for other, _ in self.words if other == lst) <= 64, "too many words in one list")
            return
        if e["kind"] == "platinum.decision":
            need(self.ledger == "decisions", "not a record of this ledger")
            used = {"label": e["label"], "reason": e["reason"], "provider": e["agent"]["provider"]}
        else:
            need(self.ledger == "work", "not a record of this ledger")
            used = {"actor": e["actor"]}
        for lst, w in used.items():
            need(w in BUILT_IN[lst] or (lst, w) in self.words, "a word that no record before it defines")
        need(all(e[k] == self.names[k] for k in WHOSE), "not the names in force")


# ---- files

def lines(path, limit):
    # a file that is not there holds no line; a folder, or a link to nowhere, in its place is something else
    there = path.is_file()
    need(there or not os.path.lexists(path), f"{path.name}: not a file")
    data = path.read_bytes() if there else b""
    need(data == b"" or data.endswith(b"\n"), f"{path.name}: a cut last line")
    out = data.split(b"\n")[:-1]
    need(all(len(x) <= limit for x in out), f"{path.name}: a line is too long")
    return out


def outer(record):
    """The payload and the label of a stored record: 02, u32be length and payload, then 00 or 01 with u32be length and label."""
    def field(at):
        need(len(record) >= at + 4, "a record is cut")
        n = int.from_bytes(record[at:at + 4], "big")
        need(len(record) >= at + 4 + n, "a record is cut")
        try:
            return record[at + 4:at + 4 + n].decode("utf-8"), at + 4 + n
        except UnicodeDecodeError:
            raise Refused("a record is not text")
    need(record[:1] == b"\x02", "a record of another form")
    payload, at = field(1)
    flag, label = record[at:at + 1], None
    need(flag in (b"\0", b"\x01"), "a record of another form")
    at += 1
    if flag == b"\x01":
        label, at = field(at)
    need(at == len(record), "bytes after a record")
    return payload, label


class Tree:
    """The hash tree of RFC 6962 with BLAKE3, grown leaf by leaf."""
    def __init__(self):
        self.peaks, self.size = [], 0

    def add(self, record):
        node, n = blake3(b"\0" + record), 1
        while self.peaks and self.peaks[-1][1] == n:
            left, _ = self.peaks.pop()
            node, n = blake3(b"\x01" + left + node), 2 * n
        self.peaks.append((node, n))
        self.size += 1

    def root(self):
        node = None
        for peak, _ in reversed(self.peaks):
            node = peak if node is None else blake3(b"\x01" + peak + node)
        return node


def u64(n):
    return n.to_bytes(8, "big")


CHECKPOINT_1 = {"root": hex_of(64), "size": is_int, "timestamp": is_int, "proposer_pubkey": signature_form, "signature": signature_form}
CHECKPOINT_2 = {"counter": is_int, "prev": hex_of(64), **CHECKPOINT_1}  # in the order they are written in


READ = """read as a ledger of {ledger}: {r1} record(s) of version 1, {r2} of version 2 ({own} of them the owner's names and words); {c1} checkpoint(s) of version 1, {c2} of version 2
checked: the exact form of every record and checkpoint; the signature of every record and checkpoint under the key {key_id}; that every checkpoint matches the records, follows the one before it, and the last covers all; the rules on names and own words; that no work event stands there twice
not checked: whether records were cut off the end, or everything was signed anew by the holder of the key (compare with an anchor or a witness); whose key it is; whether what was recorded, a name, a word or a description is true"""


def read(folder, ledger, pubkey_hex):
    """The first line and the rest of what is said of a sound ledger; `Refused` with the first fault of any other."""
    folder, key = pathlib.Path(folder), public_key(bytes.fromhex(pubkey_hex))
    key_id = blake3(bytes.fromhex(pubkey_hex))[:8].hex()
    kind = {"decisions": "platinum.decision", "work": "work.event"}[ledger]
    need((folder / "records.log").is_file(), "no ledger is there: no records.log")
    records = lines(folder / "records.log", 2 * MAX_RECORD)
    tree, owner, roots, count = Tree(), Owner(ledger), {}, collections.Counter()
    for i, line in enumerate(records):
        try:
            need(fits("(?:[0-9a-f]{2})+")(line.decode("latin-1")), "not lower-case hex")
            record = bytes.fromhex(line.decode())
            tree.add(record)
            roots[tree.size] = tree.root()
            payload, label = outer(record)
            need(len(payload.encode()) <= MAX_EVENT, "too large")
            e = parse(payload)
            need(type(e) is dict, "not an object")
            if type(e.get("v")) is int and e["v"] == 2:
                event_2(e)
                prefix = b"entropa-event-v2\0"
            else:
                event_1(e, kind)
                prefix = b"entropa-explorer-event-v1\0"
            need(canon(e) == payload, "not the one text of this event")
            need(label == e["kind"], "the label is not the kind")
            body = canon({k: v for k, v in e.items() if k != "sig"}).encode()
            need(verifies(key, blake3(prefix + len(body).to_bytes(4, "big") + body), bytes.fromhex(e["sig"])), "the signature does not verify")
            need(e["v"] == 1 or e["key_id"] == key_id, "names another key")
            owner.take(e)
            count["record", e["v"]] += 1
            count["owner"] += e["kind"].startswith("owner.")
        except Refused as why:
            raise Refused(f"record {i}: {why}")
    size, before = 0, None
    checkpoints = lines(folder / "checkpoints.log", MAX_CHECKPOINT_LINE)
    for n, line in enumerate(checkpoints):
        try:
            c = parse(line.decode("utf-8", "replace"))
            need(type(c) is dict and "log_id" not in c, "a version this reader does not read")
            chained = "counter" in c
            count["checkpoint", 1 + chained] += 1
            fields = CHECKPOINT_2 if chained else CHECKPOINT_1
            shape(c, fields, "checkpoint")
            need(json.dumps({k: c[k] for k in fields}, separators=(",", ":")).encode() == line, "not the one text of this checkpoint")
            need(c["proposer_pubkey"] == pubkey_hex, "signed by another key")
            need(size <= c["size"] and roots.get(c["size"], blake3(b"\0") if c["size"] == 0 else None) == bytes.fromhex(c["root"]),
                 "does not match the records")
            size = c["size"]
            signed = bytes.fromhex(c["root"]) + u64(c["size"]) + u64(c["timestamp"])
            if chained:
                counter, prev = before or (0, bytes(32))
                need((c["counter"], c["prev"]) == (counter + 1, prev.hex()), "does not follow the one before it")
                signed = b"entropa-checkpoint-v2\0" + u64(c["counter"]) + prev + signed
                before = c["counter"], blake3(b"entropa-checkpoint-chain-v2\0" + signed + c["signature"].encode())
            else:
                need(before is None, "an older form after a newer one")
            need(verifies(key, signed, bytes.fromhex(c["signature"])), "the signature does not verify")
        except Refused as why:
            raise Refused(f"checkpoint {n}: {why}")
    need(size == len(records), "the last checkpoint does not cover every record")
    said = f"OK records={len(records)} checkpoints={len(checkpoints)}"
    return said, READ.format(key_id=key_id, ledger=ledger, r1=count["record", 1], r2=count["record", 2], own=count["owner"],
                             c1=count["checkpoint", 1], c2=count["checkpoint", 2])


def verdict(folder, ledger, key):
    """The first line and the rest of what is said. Whatever cannot be read is refused by name, never an error of this program."""
    try:
        need(ledger in LISTS_OF, "the kind of ledger is neither decisions nor work")
        if len(key) < 1000 and pathlib.Path(key).is_file():
            key = pathlib.Path(key).read_text().strip()
        need(hex_of(3904)(key), "not an ML-DSA-65 public key")
        return read(folder, ledger, key)
    except Refused as why:
        return f"REFUSED {why}", ""
    except OSError as e:
        return f"REFUSED a file cannot be read: {e.strerror or type(e).__name__}", ""
    except ValueError as e:
        # a name with a zero byte, or a key file that is not text
        return f"REFUSED a name or a key file is not text: {type(e).__name__}", ""


def answer(line):
    """The first line for one line of `--many`."""
    parts = line.rstrip(b"\r\n").split(b"\t")
    if len(parts) != 3:
        return "REFUSED not three arguments parted by tabs"
    try:
        return verdict(*(p.decode("utf-8") for p in parts))[0]
    except UnicodeDecodeError:
        return "REFUSED the arguments are not text"


def main(argv):
    if argv[1:] == ["--many"]:
        for line in sys.stdin.buffer:
            print(answer(line), flush=True)
        return 0
    if len(argv) != 4 or argv[2] not in LISTS_OF:
        print(__doc__, file=sys.stderr)
        return 2
    said, more = verdict(*argv[1:])
    print(said + ("\n" + more if more else ""))
    return 0 if said.startswith("OK ") else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
