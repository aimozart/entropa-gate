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
