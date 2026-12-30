# Is a page of ours the page we released?

    node check-site.mjs                      # all four sites, Node 24.7 or newer, no packages
    node check-site.mjs docs.entropa.space   # one of them

Each release of our web sites is one signed record in our public work ledger (<https://scryon.entropa.space>): a SHA-256 over the list
of all its files with their hashes. The lists are public beside the ledger (`/work/sites/<sha256>.txt`). The program takes the whole
ledger, checks each record and each checkpoint (ML-DSA-65, BLAKE3) with the public key written in the program, takes the newest release of the site
and compares each file with the one the site serves now, also under the short address people open (`/x` for `/x.html`).

| Exit | Meaning |
|---|---|
| 0 | the same |
| 1 | something differs: a file, a list, the ledger, or a redirect to another host |
| 2 | it could not be checked: not reachable, something is not there, or newer than this program |

Take the program from this repository, not from the site it checks. It asks twice, 90 seconds apart, before it calls anything different,
because a release is online a few minutes before its record is.

**What a pass does not show.** Files that are on the site and not on the list; other spellings of an address (`/x/index`, `/x` for the folder `/x/`); redirects and headers; what other visitors are served; a
ledger that is complete but older than the real one (look at the time of the newest record it prints); whether what a page says is true.
A release that was taken back in the hosting console is not recorded, so the program calls the site different until the next release.
On Scryon the ledger's own files change with each record: its parts and its list of
records are checked against the signed records instead; the index of file lists is not checked, and the program does not read it. Whoever holds our signing key can sign a new release.

Records of version 1 and version 2 are read. In version 2 the holder of the key names the ledger and defines words of their own; whether each
record keeps to the names and words in force is not looked at here (`entropa-gate work verify` does that), only that our key signed them.

Tests: `node --test check-site.test.mjs` (a made-up ledger with a throwaway key; nothing is fetched).
