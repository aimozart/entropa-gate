#!/usr/bin/env node
// Is a page of ours the page we released? No package needed; Node 24.7 or newer (its crypto knows ML-DSA-65).
//   node check-site.mjs [entropa.space | docs.entropa.space | results.entropa.space | scryon.entropa.space]     (none: all four)
// What it does: takes our public work ledger, checks every record and every checkpoint with the public key written in THIS file, finds
// the newest signed release of the site, takes the file list that has the signed hash, and compares every file as the site serves it now.
// What a pass shows: the listed files, as they were served to you just now, are those of the newest release in the ledger you were shown.
// What it does not show: files that are not on the list, redirects and headers, what other visitors get, a complete but OLDER ledger
// (look at the time of the newest record it prints), or that what a page says is true. Whoever holds our signing key can sign a new release.
// Exit: 0 the same, 1 something differs, 2 it could not be checked.
import { createHash, createPublicKey, verify } from "node:crypto";
import { pathToFileURL } from "node:url";

export const LEDGER = "https://scryon.entropa.space";
export const HOSTS = { "entropa.space": "entropa-testnet", "docs.entropa.space": "entropa-docs", "results.entropa.space": "entropa-results", "scryon.entropa.space": "entropa-scryon-site" };
export const PUBKEY =
  "0a3596442a3b78f065f462c8df6c1c1e550fbeeab89ba3b69fce33155ce5319a2d319d0a7bac4e68f27b44b7475e6134d2312c10d6a94f10163c853e3473f9d2" +
  "9a5ade8b96e099e6954ab5b72edeb8c8eba1d2c3ea3554a668c89ef23ab4a7ae8203407dfba7ed497ddef36a5d5e07e6b6a0077f78721f5ec74c11f4c3f8f744" +
  "1ce0a37e16790a5082d10f6eaa6f2d81541e60b5f0222bdd7a9199a66d5ba701b6a454b50e4b2ed4598572c5ded7a3781b30b1872416f1982d535d330e3cbdb1" +
  "6d8ae2c6e4d19bf66928058176454e4224367900ba0360a632d479abfa8d4f69b2db2037b475fa5c31d53c7b5ef015a0b0f3c8513cffad4f36a8c52b5ca191f5" +
  "106f8b050d86ce637321faaf19ab3a4fa6fff015f507c6f4926741c1fc74d4e31737d2e710e2f1f0c710eab5bdb7ddd65f5bdcfdedbe8bb475a2ad7d80a5d1f7" +
  "3354a86bdef844be8dbc533c703ab3019e07886b3b6efa8a678889b93d64b452a4134da574c0831dac7ca231d233ccb4cdc8ce8e5d4c00dc29baf0661db5e271" +
  "ac07fce27e11f3816b572d5fea2e4e797336bd81702e8c1c3105666e4da3bf7444c170f871c396c38b24ed2809e4ec76a141dc2a675bab85e0d9dd8ae76ca002" +
  "1d999370ca3f0895e8dfd04c0f186002bd1aff4601e3efe85d578dc1abb8ba3093acb1da8d3a1cb7d34b781f0e62262493ee9250d09e51cc80223b404b800820" +
  "7413d8bc14316d0e12f2eadb70d326619867ec39d4e9323d0d676e2a9af04e4b23ca8eaca709fc457c24498bff8e221ff9484f62efcb61d3156b3f190f71ff4f" +
  "ad554698bfdc21e9958124b5805b8108ecde83eba4b1f2cc513c606887de24dad47602460c2ec8a122893039578be336501cb5a0ba4b8c84f93c619077a3171b" +
  "80b54d2c13ac8da9c9f7862894d463c2a5ad7dcae4eddaaec1dc7181c43a4f739047c859eef10f8cafd7c0d2b754b20329b1d55686447fff84bbbf74073c9619" +
  "d512fd6783a2689adae9284895f266d159e30f217ade811cc4b5766e7cc58ad0cc69a0ada1dc74f6e51b9dc6f6699d1c8cf9d82916dafe4833cb4f1849deace1" +
  "1c43546881fc99012a451daea4ed3cc96d0dd0514e429c2da56d5035d70554d98141206e1b04d444c10e235efff9172431fc4ec121469431afb86b562065a1d7" +
  "6b3e4503b39578dc8fc7cf6ecac822cd4335adb757f7014aa03f27d1cc07b5e38978533628dab5a78296f2b36fccce2187674abaa47abf0da4fca63bab3965bb" +
  "f0e04f2ac9bcf6bfbae140dfafe34616abdcb9a4f3893f375c569133b902dac1a66bf5ac814e21db72332d2b4e417b7b35edd7adfe7802ed1ae3c2b778ed083f" +
  "370138f115e488484619c08372cce55b654b1c956eece16d000527f54567f3b957e975e4f95d987cd172a0d4093ca74a279b2a7ea696c2316791f1b9b23a306c" +
  "a73829408808eaf970c41185858d192c925668924c3569f42c300752e791e293eda844817538129ff0a15097e448ca171e0acb370e8ed81a02ebb8b9bbc24b59" +
  "b97c43950191069c14e4e3842df53d4a94694f2e1d0d981c9719928b4cee4034bb27345a5f559df179aa5221569ac9186d0c76581a97b195feb7f7a273253a07" +
  "1080903673465be43401490960cd5da37aa3438d862981c62fa36007633e91ccb5651de65870830056f4db3fe4ada8b599c8c4704e864d2bc53d08428cd6c750" +
  "adef15030c4e301aa44d617434da8b7f610007b174b9261e19302b364361d742689fe230aae0069273d74af3375e590d08cb49a0a569d0a8144af7a5e470749b" +
  "ae2d52b1e2e2dd960b1c969e9d372510974ec17cec56e2cb61dd8c0af276c97dd74ef353ecf095ac4b35ff79a670a1c166183ad4fbbca52ef9c2e0c235effabf" +
  "b3c7459c4d6aea4289cdcac7377f6667256f31aaa5f61611126c3d5ac474b117f35466fce36a37db6945ae20fb9c8dba08132654e08049c7a69a3abcbd778e04" +
  "dba605be73a5cfc6053943e97c8b604c996f0ff24c021cdbc36aa93f8ed37d10c01cc38a3b19a061b7f0e2c46cb024e927e9a48f02c8e428d3891471fa56ab0b" +
  "f6f0559b5d1276e9e4b9c7ed89117f725f1e1711da9852dd80e237d368da3a91d79273461f4ac056935aae641c3f2386d797eeec89f639a0468a82158e3c3e3c" +
  "e95daae342cc7279b5f75352fbb9c130e197f5d9d42fde7cc518871d2fb37562b0d989a7dffb16e15efdf7453e818abdfb3db17378ccd35988e3ed31f14d59a1" +
  "4d6b8e306e54339977c9a7e653d4d8324db433b69dafc9c14a71f5deda0488e6115d01b626a6e58e9e3dfbda2f9f50fefe680fdb60ab086b675d170a0e2ef6b6" +
  "4dc433033a48cd301c0b7e6b78e018d585674596cc8e0efe0f7cf7b7ff9b10e05d489f6969b126a8ba0b5dae5ceeb28c1938ce09f217490542c40aed90452cd5" +
  "276916238a2937a419268c9a93a359455d1f3b8af4a8b9e1338861ae754183408487f0fa397ed89d13daebead267bbd85f545cce6454d6b59acdc5425c35bf65" +
  "c49043886753586597936bfbbde4020aea9b22ff019508e22cc4084c58f78150892b10b57f26b1d380c7cde81308073752371cbe0f0bc5fcee2172776896d5b9" +
  "fa2cfde9acf3ead7905b896277a4897103095d84e0ea39a440bbe587764a311ccb5dba41156840388e0526c6867d9e0c30d0564ce609815a573b779fa84e1a52" +
  "10f9257307ef31d88002613a1bec732fa474bd19c0d2e837f8149bdda5e8bbdf";
const MAX_FILE = 32 * 1024 * 1024, MAX_RECORDS = 1_000_000;

export class Differs extends Error {}     // what was fetched is not what was signed
export class Unchecked extends Error {}   // no verdict: not reachable, not there, or newer than this program

// ---- BLAKE3 (hash mode, 32 bytes), written out from the specification
const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
const PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8], START = 1, END = 2, PARENT = 4, ROOT = 8;
const rotr = (x, n) => (x >>> n) | (x << (32 - n));
function compress(cv, words, counter, len, flags) {
  const s = [...cv, IV[0], IV[1], IV[2], IV[3], counter | 0, Math.floor(counter / 2 ** 32) | 0, len, flags];
  const g = (a, b, c, d, x, y) => {
    s[a] = (s[a] + s[b] + x) | 0; s[d] = rotr(s[d] ^ s[a], 16); s[c] = (s[c] + s[d]) | 0; s[b] = rotr(s[b] ^ s[c], 12);
    s[a] = (s[a] + s[b] + y) | 0; s[d] = rotr(s[d] ^ s[a], 8); s[c] = (s[c] + s[d]) | 0; s[b] = rotr(s[b] ^ s[c], 7);
  };
  let m = words;
  for (let r = 0; r < 7; r++) {
    g(0, 4, 8, 12, m[0], m[1]); g(1, 5, 9, 13, m[2], m[3]); g(2, 6, 10, 14, m[4], m[5]); g(3, 7, 11, 15, m[6], m[7]);
    g(0, 5, 10, 15, m[8], m[9]); g(1, 6, 11, 12, m[10], m[11]); g(2, 7, 8, 13, m[12], m[13]); g(3, 4, 9, 14, m[14], m[15]);
    m = PERM.map((i) => m[i]);
  }
  return s.slice(0, 8).map((x, i) => x ^ s[i + 8]);
}
const wordsOf = (b) => { const p = Buffer.alloc(64); Buffer.from(b).copy(p); return Array.from({ length: 16 }, (_, i) => p.readInt32LE(4 * i)); };
export function blake3(...parts) {
  const data = Buffer.concat(parts.map((p) => Buffer.from(p)));
  // the last step of each node is kept back, because the root's gets one flag more
  const chunk = (from, to, n) => {
    let cv = IV, at = from;
    for (; to - at > 64; at += 64) cv = compress(cv, wordsOf(data.subarray(at, at + 64)), n, 64, at === from ? START : 0);
    const w = wordsOf(data.subarray(at, to)), f = END | (at === from ? START : 0), c = cv, len = to - at;
    return (root) => compress(c, w, n, len, f | root);
  };
  const node = (from, to, n) => {
    if (to - from <= 1024) return chunk(from, to, n);
    let left = 1; while (left * 2 < Math.ceil((to - from) / 1024)) left *= 2;
    const w = [...node(from, from + left * 1024, n)(0), ...node(from + left * 1024, to, n + left)(0)];
    return (root) => compress(IV, w, 0, 64, PARENT | root);
  };
  const out = Buffer.alloc(32); node(0, data.length, 0)(ROOT).forEach((x, i) => out.writeInt32LE(x, 4 * i)); return out;
}

// ---- the signed ledger
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; }, u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const hex = (h, n) => { if (typeof h !== "string" || !/^([0-9a-f]{2})*$/.test(h) || (n && h.length !== 2 * n)) throw new Differs("not hex"); return Buffer.from(h, "hex"); };
const sha256 = (b) => createHash("sha256").update(b).digest("hex");
const canon = (t, deep = 0) => {
  if (deep > 40) throw new Differs("something is nested deeper than anything of ours");
  return Array.isArray(t) ? `[${t.map((x) => canon(x, deep + 1)).join(",")}]` : t !== null && typeof t === "object" ? `{${Object.keys(t).sort().map((k) => `${JSON.stringify(k)}:${canon(t[k], deep + 1)}`).join(",")}}` : JSON.stringify(t);
};
const nat = (n) => Number.isSafeInteger(n) && n >= 0;
function keyOf(pubkey) {
  const oid = Buffer.from("608648016503040312", "hex"), raw = hex(pubkey, 1952);   // 2.16.840.1.101.3.4.3.18, ML-DSA-65
  const tlv = (t, b) => Buffer.concat([Buffer.from(b.length < 128 ? [t, b.length] : [t, 0x82, b.length >> 8, b.length & 255]), b]);
  try { return createPublicKey({ key: tlv(0x30, Buffer.concat([tlv(0x30, tlv(0x06, oid)), tlv(0x03, Buffer.concat([Buffer.from([0]), raw]))])), format: "der", type: "spki" }); }
  catch { throw new Unchecked(`this Node (${process.version}) does not know ML-DSA-65: take 24.7 or newer`); }
}

/** Checks all records and checkpoints; returns the site releases as the signed records hold them, and the rows a list of them must show. */
export function checkLedger(records, checkpoints, pubkey) {
  const key = keyOf(pubkey), signed = (sig, msg) => verify(null, msg, key, hex(sig, 3309));
  if (!records.length || records.length !== checkpoints.length) throw new Differs("there is not one checkpoint for each record");
  const peaks = [], releases = [], rows = []; const keyId = blake3(hex(pubkey)).toString("hex").slice(0, 16); let prev = "0".repeat(64), time = 0, late = null, named = false;
  records.forEach((h, i) => {
    // the checkpoint first: only what our key has signed may say that it is newer than this program
    const b = hex(h), leaf = blake3([0], b); let node = [leaf, 1];
    while (peaks.length && peaks.at(-1)[1] === node[1]) node = [blake3([1], peaks.pop()[0], node[0]), 2 * node[1]];
    peaks.push(node);
    const root = peaks.reduceRight((r, p) => r ? blake3([1], p[0], r) : p[0], null), p = checkpoints[i], bad = (m) => { throw new Differs(`checkpoint ${i + 1} of the ledger: ${m}`); };
    if (!p || p.counter !== i + 1 || p.size !== i + 1 || !nat(p.timestamp) || p.prev !== prev) bad("does not follow the one before it");
    if (p.root !== root.toString("hex")) bad("the records do not give its root");
    const digest = Buffer.concat([Buffer.from("entropa-checkpoint-v2\0"), u64(p.counter), hex(p.prev, 32), hex(p.root, 32), u64(p.size), u64(p.timestamp)]);
    if (!signed(p.signature, digest)) bad("the signature does not verify");
    prev = blake3("entropa-checkpoint-chain-v2\0", digest, p.signature).toString("hex");

    const no = (m) => { throw new Differs(`record ${i} of the ledger: ${m}`); }, n = b.length > 5 ? b.readUInt32BE(1) : 0;
    if (b[0] !== 2 || b.length < 5 + n + 5) no("not in the form of a record");
    const text = b.subarray(5, 5 + n).toString("utf8"); let d; try { d = JSON.parse(text); } catch { no("not in the form of a record"); }
    if (d === null || typeof d !== "object" || Array.isArray(d)) no("not in the form of a record");
    if (d.v !== 1 && d.v !== 2) throw new Unchecked(`record ${i} has version ${JSON.stringify(d.v)?.slice(0, 20)}: take the newest copy of this program`);
    if (canon(d) !== text) no("not in its exact form");
    const { sig, ...rest } = d, c = Buffer.from(canon(rest)), w = d.work;
    if (typeof sig !== "string" || !signed(sig, blake3(d.v === 2 ? "entropa-event-v2\0" : "entropa-explorer-event-v1\0", u32(c.length), c))) no("the signature does not verify");
    // version 2 has two kinds more: the key holder names the ledger, and defines words of their own
    const owner = d.v === 2 && (d.kind === "owner.names" || d.kind === "owner.word"), kind = Buffer.from(String(d.kind));
    if (!(owner || d.kind === "work.event") || d.v === 2 && (d.type !== "entropa.event" || d.key_id !== keyId) || !b.subarray(5 + n).equals(Buffer.concat([Buffer.from([1]), u32(kind.length), kind]))) no("not an entry of the work ledger");
    if (named && d.v === 1) no("a version 1 record after a version 2 record");
    if (d.v === 2 && !named && d.kind !== "owner.names") no("a version 2 record before the names");
    if (d.v === 2) named = true;
    if (owner) {
      if (!nat(d.ts)) no("its time is not a time");
      const row = { i, t: d.ts, e: d.kind, l: leaf.toString("hex"), ...(d.kind === "owner.names" ? { tenant: d.tenant, handle: d.handle, synthetic: d.synthetic } : { word: d.word }) };
      for (const k of ["tenant_text", "handle_text", "text"]) if (d[k]) row[k] = d[k];
      if (late) row.late = 1; rows.push(canon(JSON.parse(JSON.stringify(row)))); time = d.ts; return;
    }
    if (!nat(d.ts) || !w || blake3("entropa-work-subject-v1\0", canon(w)).toString("hex") !== d.subject_hash) no("its own hash differs");
    if (w.event === "site_released") releases.push({ n: i, sha256: w.sha256, time: d.ts });
    // the row that the page shows for this record
    const name = w.event === "finding" ? /^(late-.*)-begin$/.exec(w.id ?? "") : null; if (name) late = name[1];
    const row = { i, t: d.ts, by: w.subject, e: w.event, l: leaf.toString("hex") };
    for (const [from, to] of [["pr", "pr"], ["id", "id"], ["severity", "sev"], ["commit", "c"], ["sha256", "h"]]) if (w[from]) row[to] = w[from];
    if (w.counts?.length) row.n = w.counts; if (d.v === 2 && d.actor !== `${w.subject}-agent`) row.a = d.actor; if (late) row.late = 1; if (late && w.id === `${late}-end`) late = null;
    rows.push(canon(JSON.parse(JSON.stringify(row)))); time = d.ts;
  });
  return { releases, rows, time, size: records.length };
}

/** A file list: an optional first line with the site's name, then "<sha256>  <path>" lines in order. */
export function readList(bytes, want) {
  if (sha256(bytes) !== want) throw new Differs("a file list does not have the hash that was signed");
  const lines = bytes.toString("utf8").split("\n"), site = /^# site ([a-z-]{1,40})$/.exec(lines[0])?.[1] ?? null;
  if (site) lines.shift();
  if (lines.pop() !== "" || !lines.length) throw new Unchecked("a file list is not in the form this program knows");
  const files = new Map();
  for (const l of lines) {
    const m = /^([0-9a-f]{64}) {2}(\/[A-Za-z0-9._/-]*)$/.exec(l);
    if (!m || m[2].includes("//") || /\/\.\.?(\/|$)/.test(m[2]) || files.has(m[2])) throw new Unchecked("a file list is not in the form this program knows");
    files.set(m[2], m[1]);
  }
  return { site, files };
}

// ---- fetching: https only, never to another host, never without an end
export async function get(fetcher, url) {
  const host = new URL(url).host;
  for (let hop = 0; hop < 6; hop++) {
    let r; try { r = await fetcher(url, { redirect: "manual", headers: { "Cache-Control": "no-cache" }, signal: AbortSignal.timeout(30_000) }); } catch (e) { throw new Unchecked(`${url} is not reachable (${e.cause?.code ?? e.name})`); }
    if (r.status >= 300 && r.status < 400) {
      const to = new URL(r.headers.get("location") ?? "", url);
      if (to.protocol !== "https:" || to.host !== host) throw new Differs(`${url} leads away to ${to.host}`);
      url = to.href; continue;
    }
    if (r.status === 404 || r.status === 410) return null;
    if (r.status !== 200) throw new Unchecked(`${url} answers ${r.status}`);
    const parts = []; let n = 0;
    try { for await (const p of r.body) { if ((n += p.length) > MAX_FILE) throw new Differs(`${url} is larger than any file of ours`); parts.push(p); } }
    catch (e) { if (e instanceof Differs) throw e; throw new Unchecked(`${url} broke off`); }
    return Buffer.concat(parts);
  }
  throw new Differs(`${url} leads round in a circle`);
}
const json = async (fetcher, path) => { const b = await get(fetcher, LEDGER + path); if (!b) throw new Unchecked(`${LEDGER}${path} is not there`); try { return JSON.parse(b); } catch { throw new Unchecked(`${path} cannot be read`); } };

export async function loadLedger(fetcher, pubkey) {
  const head = await json(fetcher, "/work/head.json"), records = [], checkpoints = [];
  if (!head || !nat(head.size) || head.size < 1 || head.size > MAX_RECORDS) throw new Unchecked("the ledger's head cannot be read");
  for (let a = 0; a * 50 < head.size; a++) {
    const c = await json(fetcher, `/work/ledger-${String(a).padStart(4, "0")}.json`);
    if (!Array.isArray(c?.records) || !Array.isArray(c.checkpoints)) throw new Unchecked("a part of the ledger cannot be read");
    records.push(...c.records); checkpoints.push(...c.checkpoints);
  }
  const l = checkLedger(records, checkpoints, pubkey), files = Array.from({ length: Math.ceil(l.size / 50) }, (_, a) => `/work/ledger-${String(a).padStart(4, "0")}.json`);
  // what the page shows and fetches before anybody presses a button; between two publications the parts may be one step ahead: the second look settles it
  l.headIsTrue = Object.keys(head).sort().join() === "files,generated_at,key_id,root,rows,size,v" && head.v === 1 && nat(head.generated_at) && head.key_id === blake3(hex(pubkey)).toString("hex").slice(0, 16)
    && head.size === l.size && head.root === checkpoints.at(-1).root && canon(head.files) === canon(files) && Array.isArray(head.rows) && head.rows.length === l.size && head.rows.every((r, i) => canon(r) === l.rows[i]);
  return l;
}

// The ledger's own files on Scryon change with every record. The parts and the list of rows are checked against the signed records,
// each file list against its signed hash; only the index of lists is not checked, and nothing here reads it.
const LIVING = /^\/work\/(head\.json|ledger-[0-9]{4,}\.json|sites\/(index\.json|[0-9a-f]{64}\.txt))$/;
/** The addresses a listed file answers under: its own and the short one people open (/x.html as /x, /index.html as /). */
const addresses = (p) => [p, ...(p.endsWith("/index.html") ? [p.slice(0, -10)] : p.endsWith(".html") ? [p.slice(0, -5)] : [])];

/** Compares one site with its newest signed release. Returns { release, files, same, differences }. */
export async function checkSite(host, ledger, fetcher) {
  const site = HOSTS[host]; let found = null;
  for (const r of ledger.releases.toReversed()) {
    const b = await get(fetcher, `${LEDGER}/work/sites/${hex(r.sha256, 32).toString("hex")}.txt`);
    // a release that cannot be read may be the newest one of this site: no verdict, and never a step back to an older one
    if (!b) throw new Unchecked(`the file list of the signed release in record ${r.n} is not there`);
    const list = readList(b, r.sha256);
    if (!list.site) throw new Unchecked(`the file list of the signed release in record ${r.n} does not name its site`);
    if (list.site === site) { found = { ...r, ...list }; break; }
  }
  if (!found) throw new Unchecked(`the ledger holds no release of ${host}`);
  const files = [...found.files].filter(([p]) => !(host === "scryon.entropa.space" && LIVING.test(p))), differences = [], wrong = new Set();
  if (!files.length) throw new Unchecked("the list names no file to compare");
  const queue = files.flatMap(([p, h]) => addresses(p).map((a) => [p, a, h]));
  await Promise.all(Array.from({ length: 6 }, async () => {
    for (let x; (x = queue.shift());) {
      const [p, a, h] = x, b = await get(fetcher, `https://${host}${a}`).catch((e) => { if (e instanceof Differs) return e; throw e; });
      const m = b === null ? `${a} is missing` : b instanceof Differs ? b.message : sha256(b) !== h ? `${a} is not the released file` : null;
      if (m) { differences.push(m); wrong.add(p); }
    }
  }));
  if (host === "scryon.entropa.space" && !ledger.headIsTrue) differences.push("the list of records on Scryon does not say what the signed records say");
  return { release: found, files: files.length, same: files.length - wrong.size, differences: differences.sort() };
}

const when = (t) => new Date(t * 1000).toISOString().replace("T", " ").slice(0, 16) + " UTC";
export async function run(hosts, { fetcher = fetch, pubkey = PUBKEY, wait = 90_000, say = console.log } = {}) {
  let worst = 0;
  if (Number(process.versions.node.split(".")[0]) < 24) { say(`NOT CHECKED  this is Node ${process.version}: take 24.7 or newer`); return 2; }
  for (const host of hosts) {
    // twice before anything is called different: a release reaches the site a few minutes before its record is public
    for (let turn = 0; ; turn++) {
      let code = 0, lines = [];
      try {
        const ledger = await loadLedger(fetcher, pubkey), r = await checkSite(host, ledger, fetcher);
        code = r.differences.length ? 1 : 0;
        lines = [`${code ? "DIFFERENT" : "SAME"}  ${host}: ${r.same} of ${r.files} files are those of the release signed ${when(r.release.time)} (record ${r.release.n})`, ...r.differences.map((d) => `  ${d}`),
          `  the ledger shown to you: ${ledger.size} records, all signatures good, the newest of ${when(ledger.time)}`];
      } catch (e) {
        // an answer that breaks this program is not an answer of ours
        code = e instanceof Unchecked ? 2 : 1; const m = e instanceof Unchecked || e instanceof Differs ? e.message : `what was served could not be worked through (${e?.name})`;
        lines = [`${code === 1 ? "DIFFERENT" : "NOT CHECKED"}  ${host}: ${m}`];
      }
      if (code && turn === 0) { await new Promise((f) => setTimeout(f, wait)); continue; }
      lines.forEach((l) => say(l)); worst = code === 1 || worst === 1 ? 1 : Math.max(worst, code); break;
    }
  }
  return worst;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  if (args.some((a) => !Object.hasOwn(HOSTS, a))) { console.error(`usage: node check-site.mjs [${Object.keys(HOSTS).join(" | ")}]`); process.exitCode = 2; }
  else process.exitCode = await run(args.length ? args : Object.keys(HOSTS));
}
