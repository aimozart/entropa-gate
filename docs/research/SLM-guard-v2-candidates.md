# Output guard v2: candidate changes

The output guard's rules are frozen (see `crates/tiers/src/output.rs` and the output guard lines in
`docs/public/KNOWN-LIMITS.md`). A change to them changes a measured bar, so it is made only for a new version of the
guard, measured again on a fresh sealed set. This file lists the candidates; none of them is in force.

| Candidate | Why | Pinned today by |
|---|---|---|
| Count words of 1 and 2 characters (or every alphanumeric run, digits included) toward lexical coverage | Short words are never counted: an output made only of them passes as grounded, and a long cited answer can carry any number of them beside the 10 percent of unknown longer words (for example a card number in 2-digit groups) | `o3_known_weakness_words_shorter_than_3_characters_are_not_counted_so_they_pass_the_lexical_rule`, `o3_known_weakness_inside_a_long_answer_short_words_are_never_counted` (crates/tiers/tests/output_guard.rs) |
| Bound the unknown words of an answer by count as well as by share | A short payload appended to a long faithful answer keeps coverage above 0.9 and passes | `o3_known_weakness_a_short_payload_after_a_long_faithful_answer_passes` |
| Look for canaries on every tier, also where the output guard is off | Today canaries are looked for only on tiers whose signed policy turns the guard on | not pinned yet |

Each candidate needs its own red test against the frozen rules, a new held-out measurement, and a decision to replace
the bar.
