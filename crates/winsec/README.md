# entropa-winsec

Reads a file's owner and discretionary access list on Windows and returns them as plain data (SID strings and account types, entry
kinds, masks, the inherited flag), plus the current user's SID. It makes no decision: the caller applies its own rule.

It is the only crate of the Entropa Gate workspace allowed to hold `unsafe` code, and that code is compiled on Windows only; on every
other platform the crate forbids `unsafe` and its read functions return `Unsupported`. Every `unsafe` block carries a comment saying
why it is sound, and every descriptor the system allocates is freed on every path.

Limits: an access list does not show every way an administrator can reach a file (taking ownership, backup and restore privileges).
## Example

```rust
match entropa_winsec::current_user() {
    Ok(user) => println!("running as {user:?}"),
    // every platform but Windows
    Err(e) => println!("not available here: {e:?}"),
}
```

## Status

Pre-1.0: the interface can change in any 0.x release. It is a research prototype and has had no independent review;
please do not rely on it to protect real data. It comes with no warranty (Apache-2.0).

## Security

Do not open a public issue for a security problem. Report it privately through the contact form at
<https://entropa.space/contact> and say "security report" in the message.

Licensed under Apache-2.0.
