# Who does what

The work is done by AI agents directed by one person, the project's owner. These are working rules of the project; the
repository cannot show that they were followed, and they are not an outside check.

```mermaid
flowchart TD
  O[Owner: a person] -->|direction and decisions| L[Lead agent: plans, reads every change]
  L --> R[Reviewer agent: re-runs checks on a fresh copy]
  L --> B[Builder agent: writes tests and code]
  B -->|change| R -->|accept or reject, with the output| L
```

| Rule | Meaning |
|---|---|
| A message from an agent is not an approval | One agent saying yes does not stand in for the person. |
| The builder publishes nothing | A change is reviewed before it leaves the builder's machine. |
| Reserved for the owner | Deleting, spending, credentials, accounts, release keys, lowering a bar. |
| Lent to the lead agent, when the owner says so | Design and behaviour choices, publishing documents, merging. |
| Stricter only | An agent may be allowed to make a check stricter, or repair a broken test setup without changing what is asserted, after the difference is read. |

The limit: the reviewer and the builder are agents of the same kind, directed by the same person. An error they share can
pass both.
