# entropa-approvals

Signed approval records for actions that need a second party: request, approve, deny and consume events signed with
ML-DSA-65, an actor directory, a deterministic replay of the log with the validity rules, and a gate over the result.

## Example

```rust
use entropa_approvals::*;
use entropa_core::transparency_log::TransparencyLog;
use entropa_core::Probe;

# fn main() -> Result<(), ApprovalError> {
let (person, agent) = (Probe::spawn(), Probe::spawn());
let mut directory = Directory::new();
let person_id = directory.add(Actor {
    pubkey_hex: person.pubkey_hex(),
    role: Role::Human,
    may_approve: vec![ActionClass::Delete],
    may_attest_for: vec![],
    revoked_at: None,
});
let agent_id = directory.add(Actor {
    pubkey_hex: agent.pubkey_hex(),
    role: Role::Ai,
    may_approve: vec![],
    may_attest_for: vec![],
    revoked_at: None,
});

// the subject is the hash of what would be done, never its content
let subject = "0".repeat(64);
let now = 1_700_000_000;
let request = sign(&agent, &Event::request(&agent_id, now, ActionClass::Delete, &subject, "change:1", 600))?;
let approve = sign(&person, &Event::approve(&person_id, now + 1, &request.event.request_id, None, None))?;
let mut log = TransparencyLog::new();
append_event(&mut log, &request)?;
append_event(&mut log, &approve)?;

let state = replay(&log, &directory, now + 2);
let policy = AttestationPolicy { accepted_for: vec![] };
let decision = check(&state, ActionClass::Delete, &subject, now + 2, &policy);
assert!(matches!(decision, GateDecision::Allowed { .. }));
# Ok(())
# }
```

## Limits

- The log records approvals; it is not an authority on its own. Whoever holds the directory decides who may approve what.
- A decision can be attested by a listed actor on behalf of a person who holds no key. That is weaker than the person's own
  signature, and the gate accepts it only for the classes the caller's policy lists.
- Event times are chosen by the signer; a time more than the allowed clock skew in the future is rejected.

## Status

Pre-1.0: the interface can change in any 0.x release. It is a research prototype and has had no independent review;
please do not rely on it to protect real data. It comes with no warranty (Apache-2.0).

## Security

Do not open a public issue for a security problem. Report it privately through the contact form at
<https://entropa.space/contact> and say "security report" in the message.

Licensed under Apache-2.0.
