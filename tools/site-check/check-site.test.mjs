// node --test check-site.test.mjs : a made-up ledger and made-up sites, signed with a throwaway key; nothing is fetched.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { blake3, run, HOSTS, LEDGER, PUBKEY } from "./check-site.mjs";

const { publicKey, privateKey } = generateKeyPairSync("ml-dsa-65"), other = generateKeyPairSync("ml-dsa-65").privateKey;
const pubkey = publicKey.export({ format: "der", type: "spki" }).subarray(-1952).toString("hex");
const sha = (b) => createHash("sha256").update(b).digest("hex"), u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; }, u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const canon = (t) => Array.isArray(t) ? `[${t.map(canon).join(",")}]` : t && typeof t === "object" ? `{${Object.keys(t).sort().map((k) => `${JSON.stringify(k)}:${canon(t[k])}`).join(",")}}` : JSON.stringify(t);
const DOCS = "docs.entropa.space", SCRYON = "scryon.entropa.space";

function ledger(works, { key = privateKey, edit = {}, spaced = -1, cp = {}, raw = {}, keepSig = false } = {}) {
  const records = [], checkpoints = [], leaves = []; let prev = "0".repeat(64);
  const root = (l) => { if (l.length === 1) return l[0]; let k = 1; while (k * 2 < l.length) k *= 2; return blake3([1], root(l.slice(0, k)), root(l.slice(k))); };
  works.forEach((work, i) => {
    const d = { v: 1, kind: "work.event", ts: 1_800_000_000 + i, work, subject_hash: blake3("entropa-work-subject-v1\0", canon(work)).toString("hex"), ...edit[i] }, c = Buffer.from(canon(d));
    if (!keepSig || !d.sig) d.sig = sign(null, blake3("entropa-explorer-event-v1\0", u32(c.length), c), key).toString("hex");
    const p = Buffer.from(raw[i] ?? (i === spaced ? JSON.stringify(d, null, 1) : canon(d))), r = Buffer.concat([Buffer.from([2]), u32(p.length), p, Buffer.from("\x01\0\0\0\x0awork.event", "latin1")]);
    records.push(r.toString("hex")); leaves.push(blake3([0], r));
    const q = { counter: i + 1, prev, root: root(leaves).toString("hex"), size: i + 1, timestamp: d.ts, ...cp[i] }, g = Buffer.concat([Buffer.from("entropa-checkpoint-v2\0"), u64(q.counter), Buffer.from(q.prev, "hex"), Buffer.from(q.root, "hex"), u64(q.size), u64(d.ts)]);
    q.signature = sign(null, g, key).toString("hex"); checkpoints.push(q); prev = blake3("entropa-checkpoint-chain-v2\0", g, q.signature).toString("hex");
  });
  return { records, checkpoints, works, leaves: leaves.map((x) => x.toString("hex")) };
}
const list = (files, site) => (site ? `# site ${site}\n` : "") + Object.entries(files).map(([p, b]) => `${sha(b)}  ${p}\n`).join("");
const short = (p) => p.endsWith("/index.html") ? p.slice(0, -10) : p.endsWith(".html") ? p.slice(0, -5) : null;
/** Sites with one release each by default; `more` are further releases [host, files, named]. Returns everything that is served, by URL. */
function world({ releases, more, others = more?.length ?? 3, ...o } = {}) {
  releases ??= [["entropa.space", { "/index.html": "home" }], [DOCS, { "/index.html": "docs", "/a/b.html": "page" }], [SCRYON, { "/index.html": "explorer", "/work/head.json": "old head" }]];
  const texts = releases.map(([h, f, named = true]) => list(f, named && HOSTS[h])), noise = more ?? Array.from({ length: others }, (_, i) => ({ event: "pr_merged", pr: i + 1 }));
  const l = ledger([...noise, ...texts.map((t) => ({ event: "site_released", sha256: sha(t) }))], o), w = {};
  releases.forEach(([h, f]) => Object.entries(f).forEach(([p, b]) => { w[`https://${h}${p}`] = b; const q = short(p); if (q) w[`https://${h}${q}`] = b; }));
  for (let a = 0; a * 50 < l.records.length; a++) w[`${LEDGER}/work/ledger-${String(a).padStart(4, "0")}.json`] = JSON.stringify({ records: l.records.slice(50 * a, 50 * a + 50), checkpoints: l.checkpoints.slice(50 * a, 50 * a + 50) });
  let late = null;
  const rows = l.works.map((x, i) => {
    if (/^late-.*-begin$/.test(x.id ?? "")) late = x.id.slice(0, -6);
    const o = { i, t: 1_800_000_000 + i, e: x.event, ...(x.pr && { pr: x.pr }), ...(x.id && { id: x.id }), ...(x.sha256 && { h: x.sha256 }), l: l.leaves[i], ...(late && { late: 1 }) };
    if (late && x.id === `${late}-end`) late = null; return o;
  });
  w[`${LEDGER}/work/head.json`] = JSON.stringify({ v: 1, generated_at: 1_800_000_000, key_id: blake3(Buffer.from(pubkey, "hex")).toString("hex").slice(0, 16), size: l.records.length, root: l.checkpoints.at(-1).root, files: Array.from({ length: Math.ceil(l.records.length / 50) }, (_, a) => `/work/ledger-${String(a).padStart(4, "0")}.json`), rows });
  texts.forEach((t) => { w[`${LEDGER}/work/sites/${sha(t)}.txt`] = t; });
  return { w, l, lists: texts.map((t) => `${LEDGER}/work/sites/${sha(t)}.txt`) };
}
async function go(w, hosts = [DOCS], o = {}) {
  const out = [], fetcher = async (u) => { const x = typeof w === "function" ? w(u) : w[u]; if (x instanceof Error) throw x; return x === undefined ? new Response("", { status: 404 }) : typeof x === "object" ? new Response(null, { status: x.status ?? 301, headers: x.to ? { location: x.to } : {} }) : new Response(x); };
  const code = await run(hosts, { fetcher, pubkey, wait: 0, say: (s) => out.push(s), ...o }); return { code, out: out.join("\n") };
}
const expect = async (w, code, text, hosts, o) => { const r = await go(w, hosts, o); assert.equal(r.code, code, r.out); assert.match(r.out, text); };

test("BLAKE3 gives the published values", () => {
  // from the official test vectors: input byte i is i mod 251
  const input = (n) => Buffer.from(Array.from({ length: n }, (_, i) => i % 251));
  assert.equal(blake3("").toString("hex"), "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");
  assert.equal(blake3(input(1)).toString("hex"), "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213");
  assert.equal(blake3(input(1024)).toString("hex"), "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7");
  assert.equal(blake3(input(1025)).toString("hex"), "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444");
  assert.equal(blake3(input(2048)).toString("hex"), "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a");
});
test("the same files: all sites pass", async () => { const { w } = world(); await expect(w, 0, /SAME {2}docs\.entropa\.space: 2 of 2/, [DOCS, SCRYON, "entropa.space"]); });
test("more than one part of the ledger", async () => expect(world({ others: 57 }).w, 0, /60 records/));
test("a changed byte", async () => { const { w } = world(); w[`https://${DOCS}/a/b.html`] = "pagf"; await expect(w, 1, /\/a\/b\.html is not the released file/); });
test("a missing file", async () => { const { w } = world(); delete w[`https://${DOCS}/a/b.html`]; await expect(w, 1, /\/a\/b\.html is missing/); });
test("a list that was changed", async () => { const { w, lists } = world(); w[lists[1]] = list({ "/index.html": "evil" }, "entropa-docs"); w[`https://${DOCS}/index.html`] = "evil"; await expect(w, 1, /does not have the hash that was signed/); });
test("an older release offered as the newest: the newer list is held back", async () => {
  const { w, lists } = world({ releases: [[DOCS, { "/index.html": "old" }], [DOCS, { "/index.html": "new" }]] }); w[`https://${DOCS}/index.html`] = "old";
  await expect(w, 1, /is not the released file/); delete w[lists[1]]; await expect(w, 2, /file list of the signed release in record 4 is not there/);
});
test("a list without a name gives no verdict, whatever the index says", async () => {
  const old = { "/index.html": "old" }, claim = (w, n, host) => { w[`${LEDGER}/work/sites/index.json`] = JSON.stringify({ releases: [{ n, host }] }); };
  let w = world({ releases: [[DOCS, old, false], [DOCS, { "/index.html": "new" }, false]] }).w; w[`https://${DOCS}/index.html`] = "old"; claim(w, 4, "entropa.space"); await expect(w, 2, /does not name its site/);
  w = world({ releases: [[DOCS, { "/index.html": "docs" }], ["entropa.space", { "/index.html": "home" }, false]] }).w; w[`https://${DOCS}/index.html`] = "home"; claim(w, 4, DOCS); await expect(w, 2, /record 4 does not name its site/);
  w = world({ releases: [["entropa.space", { "/index.html": "home" }, false], [DOCS, { "/index.html": "docs" }]] }).w; await expect(w, 0, /SAME/);
});
test("no release of this site", async () => expect(world({ releases: [["entropa.space", { "/index.html": "x" }]] }).w, 2, /no release of docs/));
test("redirects: inside the site yes, to another host, to http or in a circle no", async () => {
  const { w } = world(), p = `https://${DOCS}/a/b.html`, page = w[p];
  w[p] = { to: "/a/b" }; await expect(w, 0, /SAME/);
  w[p] = { to: "https://evil.example/a" }; w["https://evil.example/a"] = page; await expect(w, 1, /leads away to evil\.example/);
  w[p] = { to: `http://${DOCS}/a/b` }; w[`http://${DOCS}/a/b`] = page; await expect(w, 1, /leads away/);
  w[p] = { to: p }; await expect(w, 1, /circle/);
});
test("a list in another form", async () => {
  const h = sha("x");
  for (const t of [`${h}  /../x\n`, `${h}  //evil.example/x\n`, `${h}  /a/./b\n`, `${h} /x\n`, `${h}  /x`, `${h}  /x\n${h}  /y`, `${h}  /x\n${h}  /x\n`, `${h}  /x?y\n`, `${h}  https://evil/x\n`, "", "# site entropa-docs\n", `# site entropa-docs\r\n${h}  /x\n`]) {
    const { w } = world(), l = ledger([{ event: "site_released", sha256: sha(t) }]);
    w[`${LEDGER}/work/ledger-0000.json`] = JSON.stringify(l); w[`${LEDGER}/work/head.json`] = '{"size":1}'; w[`${LEDGER}/work/sites/${sha(t)}.txt`] = t;
    await expect(w, 2, /not in the form this program knows/);
  }
});
test("Scryon: the ledger's own files are checked against the records, everything else against the list", async () => {
  const files = { "/index.html": "explorer", "/work/head.json": "old head", "/work/ledger-0000.json": "old part", "/work/sites/index.json": "old index", "/work/app.js": "script", "/work/sites/x.html": "page", "/work/head.jsonx": "p2" };
  const more = [{ event: "finding", id: "late-1-begin" }, { event: "pr_merged", pr: 7 }, { event: "finding", id: "late-1-end" }, { event: "pr_merged", pr: 8 }], fresh = () => world({ more, releases: [[SCRYON, files]] }).w, h = `${LEDGER}/work/head.json`;
  await expect(fresh(), 0, /4 of 4/, [SCRYON]);
  for (const p of ["/index.html", "/work/app.js", "/work/sites/x.html", "/work/head.jsonx"]) { const w = fresh(); w[`${LEDGER}${p}`] = "evil"; await expect(w, 1, /is not the released file/, [SCRYON]); }
  const heads = [(d) => { d.rows[1].pr = 9; }, (d) => { d.rows.pop(); }, (d) => { d.root = "0".repeat(64); }, (d) => { delete d.rows[1].late; }, (d) => { d.rows[3].late = 1; }, (d) => { d.rows[0].note = "x"; }, (d) => { d.rows[2].l = d.rows[1].l; }, (d) => { d.rows = "x"; },
    (d) => { d.files[0] = "https://evil.example/work/ledger-0000.json"; }, (d) => { d.files.push("/work/ledger-0001.json"); }, (d) => { d.files = []; }, (d) => { d.key_id = "0123456789abcdef"; }, (d) => { d.v = 2; }, (d) => { d.note = 1; }, (d) => { delete d.key_id; }];
  for (const f of heads) { const w = fresh(), d = JSON.parse(w[h]); f(d); w[h] = JSON.stringify(d); await expect(w, 1, /the list of records on Scryon/, [SCRYON]); }
  // a list that stops short: once is the moment of publishing, twice is not
  const w = fresh(), full = w[h], d = JSON.parse(full); d.size--; d.rows.pop(); d.root = JSON.parse(w[`${LEDGER}/work/ledger-0000.json`]).checkpoints[d.size - 1].root; const short = JSON.stringify(d); let n = 0;
  await expect((u) => (u === h && n++ === 0 ? short : w[u]), 0, /SAME/, [SCRYON]); w[h] = short; await expect(w, 1, /the list of records on Scryon/, [SCRYON]);
  for (const deep of [100, 100_000]) { w[h] = full.replace('"rows":[', `"rows":[${"[".repeat(deep)}${"]".repeat(deep)},`); await expect(w, 1, /DIFFERENT/, [SCRYON]); }
});
test("the address people open serves the same bytes as the listed file", async () => {
  for (const p of ["/", "/a/b"]) { const { w } = world(); w[`https://${DOCS}${p}`] = "evil"; await expect(w, 1, new RegExp(`${p} is not the released file`)); delete w[`https://${DOCS}${p}`]; await expect(w, 1, /is missing/); }
  const { w } = world({ releases: [[DOCS, { "/a/index.html": "x" }]] }); w[`https://${DOCS}/a/`] = "evil"; await expect(w, 1, /\/a\/ is not the released file/);
});
test("a ledger signed by somebody else, or changed", async () => {
  await expect(world({ key: other }).w, 1, /checkpoint 1 of the ledger: the signature does not verify/);
  const part = `${LEDGER}/work/ledger-0000.json`, change = async (f, text) => { const { w, l } = world(); f(l); w[part] = JSON.stringify(l); await expect(w, 1, text); };
  await change((l) => l.records.splice(1, 1), /not one checkpoint for each/); await change((l) => { l.records.splice(1, 1); l.checkpoints.splice(1, 1); }, /checkpoint 2 of the ledger/);
  await change((l) => { [l.records[0], l.records[1]] = [l.records[1], l.records[0]]; }, /do not give its root/); await change((l) => { l.checkpoints[2].timestamp++; }, /checkpoint 3 of the ledger: the signature/);
  await change((l) => { l.checkpoints[2].prev = "0".repeat(64); }, /follow/); await change((l) => { l.records[1] = l.records[1].replace("22707222", "22707322"); }, /checkpoint 2 of the ledger: the records do not give/); await change((l) => { l.records.length = l.checkpoints.length = 0; }, /not one checkpoint/);
  await expect(world({ edit: { 1: { subject_hash: "0".repeat(64) } } }).w, 1, /record 1 of the ledger: its own hash differs/); await expect(world({ edit: { 1: { kind: "decision" } } }).w, 1, /not an entry of the work ledger/);
});
test("what our own key signed in a wrong form is not taken either", async () => {
  await expect(world({ spaced: 1 }).w, 1, /record 1 of the ledger: not in its exact form/);
  for (const cp of [{ counter: 9 }, { size: 9 }, { prev: "0".repeat(64) }]) await expect(world({ cp: { 2: cp } }).w, 1, /checkpoint 3 of the ledger: does not follow/);
});
test("a record under a good checkpoint whose own signature is wrong", async () => {
  await expect(world({ edit: { 1: { sig: "ab".repeat(3309) } }, keepSig: true }).w, 1, /record 1 of the ledger: the signature does not verify/);
});
test("a record of a later version: not checked, and never called different", async () => expect(world({ edit: { 1: { v: 3 } } }).w, 2, /newest copy of this program/));
test("only what stands under a good checkpoint can ask for a newer program", async () => {
  const wrap = (x) => { const p = Buffer.from(x); return Buffer.concat([Buffer.from([2]), u32(p.length), p, Buffer.from("\x01\0\0\0\x0awork.event", "latin1")]).toString("hex"); };
  for (const x of ['{"v":2}', "null", "7", "[]", '""', "{", '{"v":1}']) { const { w, l } = world(); l.records[1] = wrap(x); w[`${LEDGER}/work/ledger-0000.json`] = JSON.stringify(l); w[`https://${DOCS}/a/b.html`] = "evil"; await expect(w, 1, /DIFFERENT.*checkpoint 2 of the ledger/); }
  for (const [x, code] of [["null", 1], ["7", 1], ["[]", 1], ['{"v":1}', 1], ['{"v":2}', 1], ['{"v":3}', 2]]) await expect(world({ raw: { 1: x } }).w, code, /record 1/);
});
// ---- version 2: a small ledger of our own, made event by event
const keyId = blake3(Buffer.from(pubkey, "hex")).toString("hex").slice(0, 16), base = { v: 2, type: "entropa.event", key_id: keyId, ts: 1_800_000_000 };
const names = (o) => ({ ...base, kind: "owner.names", ledger: "work", tenant: "acme", handle: null, synthetic: false, tenant_text: "A yard", handle_text: null, ...o });
const word = (o) => ({ ...base, kind: "owner.word", list: "actor", word: "x-bot", text: "A program", ...o });
const work = (w, o) => ({ ...base, kind: "work.event", tenant: "acme", handle: null, synthetic: false, actor: "builder-agent", agent: null, decision: "info", label: "code_change", reason: "none", work: w, subject_hash: blake3("entropa-work-subject-v1\0", canon(w)).toString("hex"), ...o });
const first = (w) => ({ v: 1, kind: "work.event", ts: base.ts, work: w, subject_hash: blake3("entropa-work-subject-v1\0", canon(w)).toString("hex") });
function world2(events, rows, { domain = {}, label = {} } = {}) {
  const site = { "/index.html": "explorer", "/work/head.json": "old head" }, text = list(site, HOSTS[SCRYON]), rel = { event: "site_released", sha256: sha(text), subject: "orchestrator" };
  const all = events.map((e) => (e === "release" ? work(rel, { actor: "orchestrator-agent" }) : e)), records = [], leaves = [], checkpoints = [], w = {}; let prev = "0".repeat(64);
  const root = (l) => { if (l.length === 1) return l[0]; let k = 1; while (k * 2 < l.length) k *= 2; return blake3([1], root(l.slice(0, k)), root(l.slice(k))); };
  all.forEach((e, i) => {
    const c = Buffer.from(canon(e)), sig = sign(null, blake3((domain[i] ?? e.v) === 1 ? "entropa-explorer-event-v1\0" : "entropa-event-v2\0", u32(c.length), c), privateKey).toString("hex"), p = Buffer.from(canon({ ...e, sig })), k = Buffer.from(label[i] ?? e.kind);
    const r = Buffer.concat([Buffer.from([2]), u32(p.length), p, Buffer.from([1]), u32(k.length), k]); records.push(r.toString("hex")); leaves.push(blake3([0], r));
    const q = { counter: i + 1, prev, root: root(leaves).toString("hex"), size: i + 1, timestamp: base.ts }, g = Buffer.concat([Buffer.from("entropa-checkpoint-v2\0"), u64(i + 1), Buffer.from(prev, "hex"), Buffer.from(q.root, "hex"), u64(i + 1), u64(base.ts)]);
    q.signature = sign(null, g, privateKey).toString("hex"); checkpoints.push(q); prev = blake3("entropa-checkpoint-chain-v2\0", g, q.signature).toString("hex");
  });
  Object.entries(site).forEach(([p, b]) => { w[LEDGER + p] = b; }); w[`${LEDGER}/`] = "explorer"; w[`${LEDGER}/work/sites/${sha(text)}.txt`] = text;
  w[`${LEDGER}/work/ledger-0000.json`] = JSON.stringify({ records, checkpoints });
  w[`${LEDGER}/work/head.json`] = JSON.stringify({ v: 1, generated_at: base.ts, key_id: keyId, size: all.length, root: checkpoints.at(-1)?.root, files: ["/work/ledger-0000.json"], rows: rows(leaves.map((l) => l.toString("hex")), rel) });
  return w;
}
const note = { event: "finding", id: "n-1", severity: "low", subject: "builder" };
const EVENTS = () => [first(note), names(), word(), work(note, { actor: "x-bot" }), work(note), names({ tenant: null, tenant_text: null, handle: "node-1", synthetic: true }), "release"];
const ROWS = (l, rel) => { const n = { by: "builder", e: "finding", id: "n-1", sev: "low", t: base.ts }; return [{ i: 0, ...n }, { i: 1, t: base.ts, e: "owner.names", tenant: "acme", handle: null, synthetic: false, tenant_text: "A yard" }, { i: 2, t: base.ts, e: "owner.word", word: "x-bot", text: "A program" }, { i: 3, ...n, a: "x-bot" }, { i: 4, ...n },
  { i: 5, t: base.ts, e: "owner.names", tenant: null, handle: "node-1", synthetic: true }, { i: 6, t: base.ts, by: "orchestrator", e: "site_released", h: rel.sha256 }].map((r, i) => ({ ...r, l: l[i] })); };
test("version 2: names, own words and work, and the list that shows them", async () => {
  await expect(world2(EVENTS(), ROWS), 0, /SAME {2}scryon\.entropa\.space: 1 of 1[\s\S]*7 records/, [SCRYON]);
  for (const f of [(r) => { r[1].tenant = "other"; }, (r) => { r[1].tenant_text = "Other"; }, (r) => { delete r[1].tenant_text; }, (r) => { r[1].synthetic = true; }, (r) => { r[2].text = "Other"; }, (r) => { r[2].word = "x-other"; }, (r) => { delete r[3].a; }, (r) => { r[3].a = "x-other"; }, (r) => { r[4].a = "builder-agent"; }, (r) => { r[5].handle_text = "A node"; }, (r) => { r[5].tenant = "acme"; }])
    await expect(world2(EVENTS(), (l, rel) => { const r = ROWS(l, rel); f(r); return r; }), 1, /the list of records on Scryon/, [SCRYON]);
});
test("version 2: what our own key signed in a wrong form is not taken", async () => {
  const bad = async (events, text, o) => expect(world2([...events, "release"], () => [], o), 1, text, [SCRYON]);
  await bad([names(), first(note)], /record 1 of the ledger: a version 1 record after/); await bad([first(note), work(note)], /record 1 of the ledger: a version 2 record before the names/); await bad([word(), names()], /record 0 of the ledger: a version 2 record before/);
  for (const e of [work(note, { type: "explorer.event" }), work(note, { key_id: "0".repeat(16) }), work(note, { kind: "platinum.decision" }), { ...word(), kind: "owner.note" }]) await bad([names(), e], /record 1 of the ledger: not an entry/);
  await bad([names(), work(note)], /record 1 of the ledger: not an entry/, { label: { 1: "owner.word" } }); await bad([names(), work(note)], /record 1 of the ledger: the signature does not verify/, { domain: { 1: 1 } });
  await bad([names(), work(note, { subject_hash: "0".repeat(64) })], /record 1 of the ledger: its own hash differs/); await bad([names({ ts: "now" })], /record 0 of the ledger: its time/); await bad([{ ...names(), v: 1 }], /record 0 of the ledger: not an entry|its signature|does not verify/);
});
test("not reachable, or an error of the server, is no verdict", async () => {
  const { w } = world(), p = `https://${DOCS}/a/b.html`; w[p] = new TypeError("fetch failed"); await expect(w, 2, /not reachable/); w[p] = { status: 503 }; await expect(w, 2, /answers 503/);
  delete w[`${LEDGER}/work/head.json`]; await expect(w, 2, /head\.json is not there/);
});
test("a release that is on its way is looked at twice", async () => {
  const { w } = world(), p = `https://${DOCS}/a/b.html`; let n = 0; await expect((u) => (u === p && n++ === 0 ? "next" : w[u]), 0, /SAME/);
});
test("an answer that breaks the program ends in a verdict line", async () => { const { w } = world(); w[`https://${DOCS}/a/b.html`] = { to: "https://[" }; await expect(w, 1, /DIFFERENT.*could not be worked through/); });
test("one bad site decides the exit code", async () => { const { w } = world(); w["https://entropa.space/index.html"] = "evil"; await expect(w, 1, /SAME[\s\S]*DIFFERENT/, [DOCS, "entropa.space"]); await expect(w, 1, /DIFFERENT[\s\S]*SAME/, ["entropa.space", DOCS]); });
test("the key in the program is the node's", () => assert.equal(blake3(Buffer.from(PUBKEY, "hex")).toString("hex"), "0554da5df2160ab31de9f75d05908cf0acc61d1dfb0b7afee7d673dbb7f9c1ec"));
