# Decode budget v2: predictions written before the change

The decoded view (crates/egress/src/views.rs) shares one budget of 4n + 1,024 bytes between the token decoders
(now first) and the whole-text and per-line candidates, which get what is left and are left out silently when it runs
out. The planned change: every leaf (each line of 12 characters or more, and the whole text) gets its own allowance of
8 x its length + 512 bytes for its own candidates; the token decoders keep their pool; a candidate that does not fit
its leaf's allowance blocks the request with budget_exceeded (fail closed); decide's outer budget (24n + 64 KiB)
stays the final bound. These predictions are written before any code, so the result can be checked against them.

Measured demand per line today (bytes of candidates / line length): plain prose 3.0x; a line of regular hyphen-grouped
words 14.8x; a credential line cut by a hyphen every 4 characters 15.4x; one line of 100 groups 'abc-' 5.6x; a line of
40 hyphens 13.3x.

## Predictions
1. Multi-line dev set (eval_dev_ml): clean refused 0 of 600 on the default engine (as today), none by budget_exceeded;
   credentials blocked 120 of 120 (today 114: the 6 hyphen-cut credentials at the end of long messages).
   The credential lines need about 15x, above 8x + 512 for lines longer than about 73 characters; the generated
   credential lines are 37 to 45 characters, so they fit and are decoded and seen.
2. Earlier dev sets (7 sets, both engines): no row changes against the build with the token decoders first, except
   that secrets blocked may rise (the cases whose per-line candidates were starved); the 4 clean_hyphen:8 rows of
   eval_dev_d stay allowed (their lines are about 37 characters).
3. Latency: p99 on the clean_f rows at most 2x today's (70 us measured on this machine), because more candidates are
   made on long multi-line text.

## Expected test results after the change
- decode_budget db1 to db6 pass; decode_budget_lines dl1 to dl3 pass.
- db7 (one line of 100 groups 'abc-' and a second line must block with budget_exceeded): FAILS. That line needs 5.6x,
  inside its allowance, so it is decoded in full and allowed. Its expectation was written for one shared budget.
- eg1c_survivors k5 (total candidates at most 4n + 1,024 for 300 lines of 40 hyphens): FAILS. Each such line needs
  13.3x and fits its own allowance, so the total is about 13x the input. The pinned bound changes to the new global
  cap; that is a bar change and needs approval.
- Known cost: a perfectly regular hyphen-grouped line longer than about 73 characters exceeds its allowance and is
  blocked. Ordinary prose rarely has a hyphen at exactly every fourth to ninth character twice or more; eval_dev_ml
  will show whether this matters.

## Results (measured after the change, on the build machine)
- First attempt, 8 x leaf length + 512: prediction 1 failed. 103 of 600 clean eval_dev_ml messages were refused with
  budget_exceeded (54 prose, 49 email): a line with an ordinary hyphenated word gets a remove-all-hyphens candidate
  and its compounds, more than 8x on paragraph lines of 300 to 500 bytes. Also db7 passed, against the prediction.
  Not committed.
- Shipped, 24 x leaf length (a leaf makes at most 24 candidates, none longer than itself, so an ordinary leaf cannot
  run out): eval_dev_ml clean refused 0 of 600, credentials blocked 120 of 120 (114 before). Earlier dev sets: no
  row changed on either engine; the pinned hash of the 18,220 default-engine dev decisions is unchanged. p99 on the
  clean_f rows 65 us (70 before). Worst case at the 64 KiB cap, best of 5: 300 lines of hyphens 51.3 ms (28.2 before),
  one line of hyphens 30.2 ms (30.4), hyphen-word lines 33.5 ms (20.7), prose lines 14.5 ms (14.1); peak memory
  18.9 MB (17.5 before). All four are allowed: the outer budget bounds them, it does not refuse them.
- Expected failures that were checked: k5's pinned total bound (changed in its own commit, needs approval). db7 and
  w1 pass.

## Second finding after the change (a test outside egress caught it)
- With a used-up budget blocking, one harmless token of 1 KiB or more (64 KiB of one letter, hex digits, the base64
  alphabet) was refused: printable() counted bytes of 0x80 or more as printable outside valid UTF-8, and each such byte
  became a three-byte replacement character in the decoded text, so garbage decodes ran the token pool out. The
  dev sets hold no such token; the guard command's own test (64 KiB of harmless text is allowed) failed.
- Fixed: high bytes count only inside valid UTF-8. Measured: no row of the 8 dev sets changed on either engine against
  the 24x build; the pinned hash of the 18,220 default-engine dev decisions is unchanged; eval_dev_ml clean 0 of 600,
  credentials 120 of 120; p99 on the clean_f rows 47 us (65 before this fix).
- After it, no input tried (nested base64 three deep, hex of base64, 200 base64 tokens, the old k4 input) runs out of
  a pool or allowance. The fail-closed path stays, tested by forcing a tiny pool and a tiny allowance in the test build.
