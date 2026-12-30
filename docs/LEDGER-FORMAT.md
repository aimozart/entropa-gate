# The bytes of a decision or work ledger

For whoever writes a reader of their own, or wants to check ours. `tools/ledger_reader/read_ledger.py` is a reader written from this page and from
the published specifications of BLAKE3 and ML-DSA-65 (NIST FIPS 204), in plain Python, with no code of the Rust programs. A test gives
both the same ledgers, sound and broken, and fails when they do not agree.
[evidence: crates/gate/tests/independent_reader.rs]

A ledger is a folder. `records.log` and `checkpoints.log` are all a reader needs. `ledger.id`, `.lock` and `witnesses.log` say nothing about
whether the records are sound. This page covers ledgers of AI decisions and of work events; checkpoints of version 3, evidence and council ledgers are
not described here.

Below, `||` joins bytes, `u32` and `u64` are big-endian, `H` is BLAKE3 with 32 bytes of output, and hex is always lower case.

## A record line
Each line of `records.log` ends in one newline and is the hex of one record of 1 to 65,536 bytes:
`02 || u32 length || payload || 01 || u32 length || label`. Without a label the record ends in `00` after the payload; no record of these ledgers does.
Nothing follows. The payload is the event, the label is its `kind`.

## The event
The payload is JSON of at most 16,384 bytes in one exact form: keys sorted, no whitespace, no key twice. Every text in these events is made of the characters from
space to `~`, and only `"` and `\` are escaped, as `\"` and `\\`. A reader writes what it has read again and refuses a payload that differs. Whole numbers go from 0 to 2^53 - 1; there are no other numbers. Every field
named here is always there, `null` where it holds nothing, and no other field is.

`sig` is an ML-DSA-65 signature in hex, with an empty context, over
`H(prefix || u32 length || the payload without sig)`. The prefix is `entropa-explorer-event-v1` and a zero byte for version 1, and `entropa-event-v2` and
a zero byte for version 2, so neither can pass as the other.

`key_id` is the first 8 bytes of `H(public key)` in hex. In version 2 it must be that of the key the signature verifies under. In
version 1 it is not compared (docs/public/KNOWN-LIMITS.md).

### Version 2
All events: `v` 2, `type` `entropa.event`, `kind`, `key_id`, `ts` (Unix seconds), `sig`. And by `kind`:

| kind | further fields |
|---|---|
| `owner.names` | `ledger` (`decisions` or `work`), `tenant`, `handle` (a name or null), `synthetic` (true or false), `tenant_text`, `handle_text` (a description or null; null where the name is null) |
| `owner.word` | `list` (`label`, `reason`, `provider` or `actor`), `word` (an own word), `text` (a description or null) |
| `platinum.decision` | `tenant`, `handle`, `synthetic`, `subject_hash` (64 hex), `label`, `decision`, `reason`, `agent`: `provider`, `model_id`, `input_tokens`, `output_tokens`, `cost_micro_usd` |
| `work.event` | `tenant`, `handle`, `synthetic`, `subject_hash`, `label` (always `code_change`), `decision` (always `info`), `reason` (always `none`), `agent` (always null), `actor`, `work` |

- **Name**: 1 to 32 of `a-z`, `0-9` and single dashes, none first or last; not beginning with `x-`; not one of `null none true false undefined unset unknown not-set
  not-recorded version-1 synthetic verified checked`.
- **Own word**: `x-` and then 1 to 32 characters in the form of a name.
- **Description**: 1 to 200 characters from space to `~`, no `@`, no space first or last or beside another, no more than five digits in a row.
- `label`, `reason`, `provider` and `actor` are a built-in word (**Built-in words** below) or an own word.
- `decision` is `allow`, `deny`, `hold`, `escalate`, `release` or `info`. `model_id` is 1 to 64 of letters, digits and `. _ : / -`.

The `work` block has `event`, `subject`, `token_id` (32 hex), `id`, `commit`, `other_commit` (40 hex), `sha256`, `other_sha256` (64 hex), `pr`, `counts`, `severity`. `subject` and
`id` are 1 to 64 of `a-z 0-9 . _ -`. Which of them an event has, and which are null:

| event | has | counts |
|---|---|---|
| `stage_accepted` | `id`, `commit` | none |
| `pr_opened`, `pr_merged` | `commit`, `pr` (not 0) | none |
| `site_released` | `commit`, `sha256` | none |
| `red_commit` | `commit`, `sha256` | failed (not 0), all |
| `green_commit` | `commit`, `other_commit` | passed, 0 |
| `test_run` | `commit`, `sha256` | three |
| `sealed_run` | `commit`, `sha256`, `other_sha256` | none |
| `finding` | `id`, `severity` (`low`, `medium`, `high`); may have `commit`, `sha256` | none |

The `subject_hash` of a version 2 work event is `H("entropa-work-subject-v1" || 00 || the work block in its exact form)`.

### Version 1
`v` 1, `type` `explorer.event`, `synthetic` always true, `kind`, `tenant`, `key_id`, `handle`, `ts`, `subject_hash`, `label`, `decision`, `reason`, `approval_ref`,
`agent`, `role`, `attested_by`, `pubkey_fingerprint`, `sig`, and `work` in a work event only. In these two ledgers `role`, `attested_by` and
`pubkey_fingerprint` are null, and `kind` is `platinum.decision` or `work.event`. `approval_ref` is 64 hex or null. `agent` is null or has the five fields of version 2,
with a provider of version 1. `decision` and the `work` block are as in version 2. Every other word comes from a fixed list below; there are no own words.
A reader does not compare the `subject_hash` of a version 1 work event with its block.

### Built-in words
The lists of version 2 never change.

- version 2, `label`: `agent_action chat classification code_generation code_review content_draft document_review extraction image_analysis ml_score moderation nl_query rag_answer recommendation summary tool_call translation`
- version 2, `reason`: `check_failed check_passed cited_receipts cost_limit gate_denied gate_pending guard_passed guard_refused human_required injection_suspected low_confidence model_error needs_review none out_of_scope policy_deny rate_limit sensitive_data timeout user_request within_limits`
- version 2, `provider`: `anthropic azure bedrock cohere deepseek fake google groq huggingface local mistral ollama openai openrouter sparkml vertex xai`
- version 2, `actor`: `builder-agent contestor-agent critic-agent human-principal observer-agent operator-agent orchestrator-agent scheduler-agent`
- version 1, `tenant`: `bigironbank entropa hippagrchealthcare`
- version 1, `handle`: `agent-bigironbank agent-entropa agent-hippagrchealthcare builder-agent contestor-agent cosigner-aws-kms critic-agent generator human-principal log-signer observer-agent operator-agent orchestrator-agent scheduler-agent witness-azure`
- version 1, `label`: `actor_registered approval_denied approval_requested audit_question bronze canary_scan case_outcome case_review ci_tests claims_triage code_change corpus_version council_decision council_finding council_packet council_rebuttal council_session crypto_inventory deploy fraud_screen gold identifier_range k_anonymity key_rotation log_integrity_check masking_check ml_score nl_query platinum policy_approved policy_verdict prereg_committed rag_answer retrieval_record rls_test rollback schema_change secret_scan silver table_read`
- version 1, `reason`: `check_failed check_passed cited_receipts council_accepted council_deferred council_no_quorum council_rejected gate_denied gate_pending guard_passed guard_refused human_required injection_suspected needs_review none policy_deny within_limits`
- version 1, `provider`: `azure bedrock fake local sparkml vertex`

## The rules over a whole version 2 ledger
1. No version 1 event follows a version 2 event.
2. The first version 2 event is `owner.names`, and its `ledger` is the kind of ledger it stands in.
3. `tenant`, `handle` and `synthetic` of every decision and work event are those of the last `owner.names` before it.
4. An own word is used only after an `owner.word` that names it in that list.
5. `label`, `reason` and `provider` belong to a decision ledger, `actor` to a work ledger.
6. A list has at most 64 different own words, a word at most 4 definitions, a ledger at most 8 `owner.names`.
7. A decision ledger holds decisions, a work ledger work events, and nothing else but the owner's two kinds.

## The rule over a whole work ledger of either version
No work event stands there twice. It is the same event when the writer (`handle` in version 1, `actor` in version 2), `ts` and the whole `work` block are the same,
also when one record is of version 1 and the other of version 2, or the names were changed between them. `entropa-gate work verify` asks this;
it is the only rule on records that the commands add to those of the library under them (`verify_ledger` in `crates/nodecore`). A decision ledger has no such
rule: the same request given twice with the same time makes the same record byte for byte, and both stand.

## Checkpoints
Each line of `checkpoints.log` ends in one newline, has at most 32,768 bytes, and is a JSON object with exactly these keys, none twice, in the
one text the program writes: no space or tab, no escape, no carriage return, and the keys in the order given here, `counter` and `prev` first in version 2.
A line with the same values in another form is refused. `counter` is there in version 2 only, and tells the two apart. `proposer_pubkey` is the public key in hex.

- Version 1: `root`, `size`, `timestamp`, `proposer_pubkey`, `signature`. Signed bytes: `root || u64 size || u64 timestamp`.
- Version 2 adds `counter` and `prev`. Signed bytes:
  `"entropa-checkpoint-v2" || 00 || u64 counter || prev || root || u64 size || u64 timestamp`. The first has counter 1 and a `prev` of 32 zero bytes. Each next one adds 1, and
  its `prev` is `H("entropa-checkpoint-chain-v2" || 00 || the signed bytes || the signature as hex text)` of the one before. No version 1 follows it.

`timestamp` comes from the writer: the time of the last event it covers, and in version 2 not less than that of the checkpoint before. A reader does not
refuse one that goes back; the order is that of `size` and `counter`.

`root` is that of the first `size` records in the tree of RFC 6962 with BLAKE3: a leaf is `H(00 || record)`, a node `H(01 || left || right)`, and the left side holds the largest
power of two smaller than the number of leaves. The root of no records is `H(00)`. Sizes never fall. All are signed by the key you were given, and the last one
covers every record.

## What our commands look at besides
`entropa-gate verify` and `work verify` refuse a ledger whose `ledger.id` is there and not in its form, though the records may be sound; a reader need
not look at it. They take the public key from the node's folder (`platinum.key`, or `node.pub` for the work ledger), and refuse when it is missing.

## What this does not say
A sound ledger can still have been cut back to an earlier checkpoint, or signed anew from the start by the key holder: compare with an anchor or a witness.
Names, words and descriptions are what the key holder wrote, checked by nobody.
