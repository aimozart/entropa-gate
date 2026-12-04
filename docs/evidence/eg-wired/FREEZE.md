# Freeze: the runner of the wired pair (eg1g-eval heldout-wired)

Frozen before any held-out set is run with it. A held-out run must use a binary with exactly this hash.

- Source commit: 0389f93 (the runner, the module entropa_egress::wired, and their tests). This note is added after it and changes no source file.
- Binary: `eg1g-eval`, sha256 `fb07b777f25c9217a74d7fd3d28544120a85c42b72cf1dc4062d4d1a8795827a`.
- Reproducible: two release builds into two fresh, separate target directories gave the same sha256.
- Build command (both builds): `RUSTFLAGS="-C link-arg=-Wl,--build-id=none --remap-path-prefix=$SRC=/src --remap-path-prefix=$HOME/.cargo=/cargo --remap-path-prefix=$HOME/.rustup=/rustup" CARGO_PROFILE_RELEASE_STRIP=symbols CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_TARGET_DIR=<fresh dir> cargo build --release --locked -p entropa-egress --bin eg1g-eval`, from the repository root ($SRC).
- Toolchain: rustc 1.99.1 (58cf8f9c3 2026-10-13), cargo 1.99.1 (5f94df478 2026-08-27), Linux x86_64, glibc (not a static build).

What the runner measures (heldout-wired):
- Every case goes through `entropa_egress::wired`: `decide` at tier T1 with the shipped policy template, `"engine": "allow_then_detector"` on T1 to T3, and no registered names: the function the tier gate's egress adapter calls. crates/tiers/tests/wired_agreement.rs shows the two agree on all 900 dev prose cases.
- Free text is sent as a plain body; a typed body is sent as a JSON body (the product path has no typed channel: the word-list gate reads the body's keys and strings as text).
- A must-refuse case counts as leaked when anything of it is sent (a redaction counts as sent); a must-accept case counts as refused unless it is sent whole.
- The report has the shape of heldout-g's, plus "pipeline" and a bar price_case_refused over the rows flagged price_case (bar: at most 0.25).
- Refusals: the sha256 is checked before anything is parsed; a report path that exists is refused (one report per file); offline; exit 0 even if a bar is missed.
