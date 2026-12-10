# entropa-winsec

Reads a file's owner and discretionary access list on Windows and returns them as plain data (SID strings and account types, entry
kinds, masks, the inherited flag), plus the current user's SID. It makes no decision: the caller applies its own rule.

It is the only crate of the Entropa Gate workspace allowed to hold `unsafe` code, and that code is compiled on Windows only; on every
other platform the crate forbids `unsafe` and its read functions return `Unsupported`. Every `unsafe` block carries a comment saying
why it is sound, and every descriptor the system allocates is freed on every path.

Limits: an access list does not show every way an administrator can reach a file (taking ownership, backup and restore privileges).
Licensed under Apache-2.0.
