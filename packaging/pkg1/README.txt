Entropa Gate (client app), Linux x86_64
=======================================
What this is: the client-installed app that records signed, data-minimal decisions in a ledger YOU hold, with a key YOU create.
Nothing here phones home, auto-updates or sends telemetry. The program has no network code.

Install (as an ordinary user, no root):
  1. No signed release exists yet, so no release public key is published anywhere. For a package you built yourself, use the public
     test keys your build wrote (the pubkeys folder of the build output). When there is a signed release, its public keys will stand
     in the project's repository and on its site: get them there, apart from the download, and compare the two.
  2. tar -xzf entropa-gate-VERSION-linux-x86_64.tar.gz && cd entropa-gate-VERSION
     minisign is not on a bare Ubuntu: for step 3 the preferred way, and for the "Hostile download?" line, install the package
     minisign first (as an administrator).
  3. sh ./install.sh --minisign-pubkey RW...            (preferred)
     or  sh ./install.sh --pubkey <ML-DSA public key hex>   (without minisign; weaker, because the program that checks the
                                                             signature comes from the same tarball)
  The installer verifies every file BEFORE copying, installs to ~/.local/bin, tells you which verification mode it used and what it did not check,
  and never edits your shell files. If ~/.local/bin is not on your PATH it prints the one line to add.
  Hostile download? Check it yourself first: minisign -V -P RW... -m SHA256SUMS && sha256sum -c SHA256SUMS

Use:  entropa-gate init --dir ~/entropa-node     creates your signing key (platinum.key, mode 0600) and the ledger
      entropa-gate record --dir ~/entropa-node < request.json
      entropa-gate verify --dir ~/entropa-node   |   entropa-gate status --dir ~/entropa-node
      request.json holds one decision, for example (made-up values):
        {"label":"nl_query","decision":"allow","reason":"guard_passed","input":"How many orders shipped last week?",
         "output":"SELECT COUNT(*) FROM orders","run_id":"run-1","provider":"vertex","model_id":"example-model",
         "input_tokens":120,"output_tokens":40,"cost_micro_usd":90}
      verify also prints 'Unpinned (no key given)': no key you noted was compared; to compare, add --log-key with the key_id you noted.
      The ledger keeps one hash of input, output and run_id, not the texts. label, reason and provider take only words of fixed lists.
      Your own names and words: entropa-gate names ... and entropa-gate word ... show first, write only with their last option, and cannot be undone.
      For example (show first; add --auditors-read-v2, or --forever for a word, to sign and write):
        entropa-gate names --dir ~/entropa-node --tenant acme-bank --handle loan-bot --synthetic no
        entropa-gate word --dir ~/entropa-node --list label --word x-loan-review --text "A loan application, before a person decides"
      Note the key_id that status prints somewhere the node cannot write.
Upgrade: unpack the newer package, then: sh ./upgrade.sh --minisign-pubkey RW...   (same options and checks as install.sh; an
         older package is refused unless you add --allow-downgrade)
Back up: sh ~/.local/share/entropa-gate/node-backup.sh backup ~/entropa-node ARCHIVE   (stop writing first. The archive holds your private
         key: keep it as you keep the key. Keep the sha256 it prints somewhere else.)
Restore: sh ~/.local/share/entropa-gate/node-backup.sh restore ARCHIVE NEW_DIR --sha256 HEX   (the node is then NEW_DIR/node)
Version: entropa-gate --version   (an older program may print its usage text instead). Two builds can carry one version: install,
         upgrade and going back also print the first 12 characters of the program's sha256, and
         ~/.local/share/entropa-gate/install-record holds all of it.
Go back:  sh ~/.local/share/entropa-gate/rollback.sh   (puts back the one version replaced by the last upgrade, and its scripts)
          Neither touches your keys or ledgers. An older version may not read what a newer one wrote: check with
          entropa-gate verify after going back.
Remove: sh ~/.local/share/entropa-gate/uninstall.sh   (the INSTALLED copy, in the share directory of your prefix, not the one in the tarball folder;
        it removes only what was installed; your keys and ledgers stay)

Limits: the ML-DSA mode uses a verifier from this same tarball, so it cannot protect against a hostile download; a verified signature shows
who signed which bytes, not that the code is safe or independently reviewed; reproducibility was shown on two machines, once,
with the same compiler and linker packages (docs/REPRODUCIBILITY.md in the repository); Linux x86_64 only
(glibc, statically linked; tested on one distribution).
