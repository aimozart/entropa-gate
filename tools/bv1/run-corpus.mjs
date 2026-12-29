// BV1: run the browser verifier (the .wasm, plain WebAssembly API, no glue) over the browser corpus in node and compare every verdict with the frozen native verdict.
// Usage: node tools/bv1/run-corpus.mjs WASM MANIFEST CORPUS_DIR   (CORPUS_DIR written by `CORPUS_EXPORT=dir cargo test -p entropa-ledger --test bundle_corpus`). Prints one line per case, a summary and timings.
import fs from "node:fs";
import path from "node:path";
const [wasmPath, manifestPath, corpusDir] = process.argv.slice(2);
const CLASS = { ok: 0, Invalid: 1, Verify: 2, Limit: 3 };
const { instance } = await WebAssembly.instantiate(fs.readFileSync(wasmPath), {});
const x = instance.exports;
const dec = new TextDecoder();
export function verify(bytes) {
  const p = x.input_reserve(bytes.length);
  // over the limit nothing is reserved (address 0): nothing is written, and verify answers "too large"
  if (p !== 0) new Uint8Array(x.memory.buffer, p, bytes.length).set(bytes);
  const code = x.verify();
  const json = dec.decode(new Uint8Array(x.memory.buffer, x.output_ptr(), x.output_len()));
  return { code, json: JSON.parse(json) };
}
const m = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
let same = 0, differ = 0;
for (const c of m.cases) {
  const bytes = c.generate ? new TextEncoder().encode(`{"pad":"${"x".repeat(c.generate.pad_bytes)}"}`) : fs.readFileSync(path.join(corpusDir, c.file));
  const want = CLASS[c.verdict.class];
  let got;
  try { got = verify(bytes); } catch (e) { got = { code: -1, json: { error: String(e) } }; }
  let ok = got.code === want;
  if (ok && want === 0) for (const k of ["records", "checkpoints", "receipts", "consistency", "witnesses", "signatures"]) ok = ok && got.json[k] === c.verdict[k];
  ok ? same++ : differ++;
  console.log(`${ok ? "SAME  " : "DIFFER"} ${c.id} native=${c.verdict.class} wasm=${got.code}`);
}
const big = new TextEncoder().encode(`{"pad":"${"x".repeat(16 * 1024 * 1024)}"}`);
const b = verify(big);
console.log(`16 MiB case: wasm=${b.code} (3 = limit) ${b.code === 3 ? "SAME" : "DIFFER"}`);
if (b.code !== 3) differ++; else same++;
// pinned verification (verify_pinned), as the native pin tests: each bundle that verifies, pinned to the log key its own
// data names (pinned, that key in the verdict), to a key differing in one character (code 2, the key not named), and to
// pins that are no fingerprint (code 1)
export function verifyPinned(bytes, pin) {
  const pinBytes = new TextEncoder().encode(pin);
  const q = x.pin_reserve(pinBytes.length);
  new Uint8Array(x.memory.buffer, q, pinBytes.length).set(pinBytes);
  const p = x.input_reserve(bytes.length);
  if (p !== 0) new Uint8Array(x.memory.buffer, p, bytes.length).set(bytes);
  const code = x.verify_pinned();
  const text = dec.decode(new Uint8Array(x.memory.buffer, x.output_ptr(), x.output_len()));
  return { code, text };
}
const pinned = m.cases.filter((c) => c.verdict.class === "ok").map((c) => [c.id, fs.readFileSync(path.join(corpusDir, c.file))]);
pinned.push(["explorer-golden-seed1-n5", fs.readFileSync("crates/explorer/tests/golden/bundle_seed1_n5.json")]);
for (const [id, bytes] of pinned) {
  const fp = JSON.parse(dec.decode(bytes)).log.fingerprint;
  const checks = [];
  const right = verifyPinned(bytes, fp);
  const rv = right.code === 0 ? JSON.parse(right.text) : {};
  checks.push(["right key", right.code === 0 && rv.pinned === true && rv.log_fingerprint === fp, right.code]);
  const other = (fp[0] === "0" ? "1" : "0") + fp.slice(1);
  const wrong = verifyPinned(bytes, other);
  checks.push(["wrong key", wrong.code === 2 && !wrong.text.includes(fp), wrong.code]);
  for (const bad of ["", "ABCDEF0123456789", "0123", "zzzzzzzzzzzzzzzz"]) {
    const r = verifyPinned(bytes, bad);
    checks.push([`malformed pin ${JSON.stringify(bad)}`, r.code === 1, r.code]);
  }
  for (const [what, ok, code] of checks) {
    ok ? same++ : differ++;
    console.log(`${ok ? "SAME  " : "DIFFER"} pinned ${id} ${what} wasm=${code}`);
  }
}
// the interface itself. This module has 32-bit addresses and sizes, the native tests run with 64 bits: a number that is cut to
// 32 bits, or an address above 2 GiB read as negative, would show only here.
const enc = new TextEncoder();
const golden = pinned.at(-1)[1], g = JSON.parse(dec.decode(golden));
function check(what, ok, got) {
  ok ? same++ : differ++;
  console.log(`${ok ? "SAME  " : "DIFFER"} interface ${what}${ok ? "" : ` got ${JSON.stringify(got)}`}`);
}
const code = (b) => { try { return verify(b).code; } catch (e) { return String(e); } };
// every number in a bundle that verifies, written another way or moved by a power of two (the low 32 bits of two of them stay)
const forms = { "+2^31": (n) => `${n + 2 ** 31}`, "+2^32": (n) => `${n + 2 ** 32}`, "+2^33": (n) => `${n + 2 ** 33}`, "+2^52": (n) => `${n + 2 ** 52}`, "+2^64": (n) => `${2n ** 64n + BigInt(n)}`, "minus": (n) => `-${n}`, ".0": (n) => `${n}.0`, "e0": (n) => `${n}e0` };
const numbers = [];
(function walk(v, at) {
  if (typeof v === "number") numbers.push(at);
  else if (v && typeof v === "object") for (const k of Object.keys(v)) walk(v[k], [...at, k]);
})(g, []);
check("the example bundle verifies when written again", code(enc.encode(JSON.stringify(g))) === 0);
for (const [form, write] of Object.entries(forms)) {
  const taken = numbers.filter((at) => {
    const c = structuredClone(g);
    const holder = at.slice(0, -1).reduce((o, k) => o[k], c), last = at.at(-1), n = holder[last];
    holder[last] = "@number@";
    const r = code(enc.encode(JSON.stringify(c).replace('"@number@"', write(n))));
    return r !== 1 && r !== 2;
  });
  check(`each of ${numbers.length} numbers as ${form}: refused`, numbers.length > 50 && taken.length === 0, taken.map((at) => at.join(".")));
}
// sizes over the limit: nothing is reserved, the answer is "too large", and a good bundle after it still verifies
const LIMIT = 5 * 1024 * 1024;
for (const size of [LIMIT + 1, 2 ** 31 - 1, 2 ** 31, 2 ** 32 - 1]) {
  const reserved = x.input_reserve(size), answer = x.verify(), pins = x.pins_reserve(size);
  check(`input of ${size} bytes`, reserved === 0 && answer === 3 && pins === 0, { reserved, answer, pins });
  check(`a good bundle after ${size}`, code(golden) === 0);
}
check("input of exactly the limit is reserved", x.input_reserve(LIMIT) !== 0);
check("an empty input", code(new Uint8Array(0)) === 1);
check("an input that is not text", code(new Uint8Array([0xff, 0xfe])) === 1);
// the witness pin file (verify_witnessed), as the native tests: the key of the example's witness, and its key id
const WITNESS_KEY_ID = "645cc068344e7f5c6f2c7b90cb39aa691a95f54da8cde2737056e249711c615a";
const witness = g.actors.find((a) => a.handle === "witness-azure");
const pinFile = JSON.stringify({ witnesses: [{ key_id: WITNESS_KEY_ID, pubkey_hex: witness.pubkey_hex }] });
function witnessed(pin, file) {
  const put = (at, b) => { if (at !== 0) new Uint8Array(x.memory.buffer, at, b.length).set(b); };
  put(x.input_reserve(golden.length), golden);
  const p = enc.encode(pin);
  put(x.pin_reserve(p.length), p);
  // a number stands for a pin file of that size, of which nothing is written
  if (typeof file === "number") x.pins_reserve(file);
  else { const f = enc.encode(file); put(x.pins_reserve(f.length), f); }
  const c = x.verify_witnessed();
  return { c, v: JSON.parse(dec.decode(new Uint8Array(x.memory.buffer, x.output_ptr(), x.output_len()))) };
}
const logKey = g.log.fingerprint;
const counted = (r) => r.c === 0 && r.v.witnesses_pinned === g.witnesses.length && r.v.witnesses_unknown === 0;
let r = witnessed(logKey, pinFile);
check("a pinned witness is counted", g.witnesses.length > 0 && counted(r), r);
r = witnessed(logKey, "{}");
check("a bad witness pin file", r.c === 1, r);
r = witnessed((logKey[0] === "0" ? "1" : "0") + logKey.slice(1), pinFile);
check("a pinned witness under another log key", r.c === 2, r);
for (const size of [256 * 1024 + 1, 2 ** 31, 2 ** 32 - 1]) {
  r = witnessed(logKey, size);
  check(`a witness pin file of ${size} bytes`, r.c === 1, r);
  r = witnessed(logKey, pinFile);
  check(`a good witness pin file after ${size}`, counted(r), r);
}
// timing: repeated verification of the medium valid bundle until 10,000 records have been verified (a bundle is limited to 5 MiB, so 10,000 records are not one bundle)
const med = fs.readFileSync(path.join(corpusDir, "valid-medium.json"));
const r0 = verify(med).json.records;
let n = 0, t0 = performance.now();
while (n < 10000) { n += verify(med).json.records; }
const ms = performance.now() - t0;
console.log(`TIMING ${n} records verified (${Math.ceil(10000 / r0)} runs of valid-medium, ${r0} records each, ${med.length} bytes): ${ms.toFixed(0)} ms in node (${(ms / n).toFixed(2)} ms per record)`);
console.log(`SUMMARY same=${same} differ=${differ} total=${same + differ}`);
process.exit(differ ? 1 : 0);
