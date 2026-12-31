# entropa-egress

A deterministic, offline check of an outbound model or tool request, made before it is sent: detectors for secrets and
personal data, redaction, a signed policy with per-tier rules, hash-only records. It holds no network client and no
learned component. Each request is allowed, allowed with redactions, or blocked, and errors block.

## Example

```rust
use entropa_egress::decide::{decide, Action, Conversation, Request};
use entropa_egress::policy::{sign_dev, template_json, DevHashVerifier, Policy, Tier};
use entropa_egress::record::{EvidenceRequest, RecordSink};

struct Discard;
impl RecordSink for Discard {
    fn emit(&self, _: &EvidenceRequest) -> Result<(), String> {
        Ok(()) // a real sink writes the record; an error here blocks the request
    }
}

// The template policy, signed with the test-only hash check. A deployment supplies its own `PolicyVerifier`.
let key = b"example only";
let text = sign_dev(&template_json("api.example.com"), key);
let policy = Policy::parse(&text, &DevHashVerifier::new(key)).unwrap();

let request = Request {
    destination: "https://api.example.com/v1/chat".into(),
    body: b"the key is AKIAIOSFODNN7EXAMPLE".to_vec(),
    body_is_json: false,
    attachments: Vec::new(),
    headers: Vec::new(),
};
let conversation = Conversation {
    key: b"example conversation".to_vec(),
    tail: String::new(),
    seen: Vec::new(),
};
let decision = decide(&request, &policy, Tier::T1, &conversation, &Discard);
assert_eq!(decision.action(), Action::Block);
```

`DevHashVerifier` is not a signature scheme: it is for tests and for this example.

## Limits

These are limits of this engine. They are not a measurement of any product or deployment built on it.

- **It misses many secrets.** In the latest sealed round on the default engine (round 12, 611 cases), 132 of 278
  secrets were not blocked (the bar was 0), among them bare random tokens, hex strings, base64 blobs and grouped keys in
  prose; 1 of 330 price rows was refused. Do not treat it as a complete secret filter.
- A credential cut between a JSON field name and anything but its own text value can be allowed, and so can an encoded
  credential cut across two fields.
- Some credential key names are not recognised: a random value assigned to one of them is allowed with an advisory hint.
- A value written after a placeholder (`password=<your-password> VALUE`) or after a `->` arrow is allowed.
- A value is tied to a credential name only when `=`, `:` or `:=` stands directly between the two. Written another way (an arrow with blanks or quotes, a
  typed declaration, a function call, a command line flag, a blank), or inside the value of another credential name, a value of no known
  format can be allowed.

The other measured results and known misses are in
[KNOWN-LIMITS](https://github.com/aimozart/entropa-gate/blob/main/docs/public/KNOWN-LIMITS.md) and
[RESULTS](https://github.com/aimozart/entropa-gate/blob/main/docs/public/RESULTS.md).

## Word list

`vocab/base-words.txt` is a modified form of the SCOWL word lists. Its copyright and permission notices are in
`vocab/NOTICE-wordlist.txt`, shipped with this crate.

## Status

Pre-1.0: the interface can change in any 0.x release. It is a research prototype and has had no independent review;
please do not rely on it to protect real data. It comes with no warranty (Apache-2.0).

## Security

Do not open a public issue for a security problem. Report it privately through the contact form at
<https://entropa.space/contact> and say "security report" in the message.

Licensed under Apache-2.0.
