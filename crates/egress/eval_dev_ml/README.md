# eval_dev_ml: multi-line messages (open dev set)

600 clean messages (100 each of prose, lists, code blocks, emails, meeting notes and Markdown tables) from 400 bytes
to 8 KB, sizes spread evenly on a log scale, and 120 messages of the same kinds with one made-up credential
assignment at the start, the middle or the end (plain, base64, hex, cut by a hyphen every 4 characters, rot13 or
reversed). All text is synthetic. Written by `cargo run -p entropa-egress --example gen_eval_dev_ml` (seed in
EG_FROZEN_ML.json); `tests/eval_dev_ml_pin.rs` checks the files against their sha256.

This set exists because the earlier dev prose sets hold short texts only and did not show how the decoded view's
budget behaves on long multi-line text. It is a dev set: its figures are dev numbers, not a sealed measurement.
