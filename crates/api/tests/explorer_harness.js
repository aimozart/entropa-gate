// Runs the internal explorer page's own script against a fake DOM and a fake API that returns hostile records, then
// prints what the script did with them: what was assigned as HTML, what as text, which attributes and handler
// properties were set. Usage: node explorer_harness.js <page.html>. Synthetic data only.
'use strict';
const fs = require('fs');
const vm = require('vm');

const html = fs.readFileSync(process.argv[2], 'utf8');
const scripts = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
const HOSTILE = ['<svg onload=alert()>', '<base href=//x.co>', '<img src=x onerror=alert(2)>', '"><svg onload=alert(3)>', "');alert(4);//"];
const log = { html: [], text: [], attrs: [], props: [], fetched: [] };

function textNode(s) {
  log.text.push(String(s));
  return { tag: '#text', _text: String(s), children: [] };
}
function el(tag) {
  const e = {
    tag, children: [], attrs: {}, listeners: {}, style: {}, dataset: {}, value: '', _text: '',
    classList: { add() {}, remove() {}, toggle() {} },
    get innerHTML() { return ''; },
    set innerHTML(v) { log.html.push(String(v)); },
    get outerHTML() { return ''; },
    set outerHTML(v) { log.html.push(String(v)); },
    insertAdjacentHTML(_p, v) { log.html.push(String(v)); },
    get textContent() { return this._text; },
    set textContent(v) { this._text = String(v); this.children = []; log.text.push(String(v)); },
    get innerText() { return this._text; },
    set innerText(v) { this.textContent = v; },
    setAttribute(n, v) { this.attrs[n] = String(v); log.attrs.push([String(n), String(v)]); },
    getAttribute(n) { return this.attrs[n]; },
    appendChild(c) { this.children.push(c); return c; },
    append(...cs) { cs.forEach((c) => this.children.push(typeof c === 'string' ? textNode(c) : c)); },
    prepend(...cs) { this.append(...cs); },
    replaceChildren(...cs) { this.children = []; this.append(...cs); },
    removeChild() {}, remove() {},
    addEventListener(t, f) { (this.listeners[t] ||= []).push(f); },
    fire(t) { (this.listeners[t] || []).forEach((f) => f({ preventDefault() {}, target: this })); },
  };
  return new Proxy(e, {
    set(t, k, v) {
      if (typeof k === 'string' && /^on/.test(k)) log.props.push([k, typeof v]);
      if (['href', 'src', 'download', 'title', 'className', 'id', 'target', 'rel', 'action'].includes(k)) log.attrs.push([k, String(v)]);
      return Reflect.set(t, k, v);
    },
  });
}
const ids = {};
const document = {
  getElementById: (id) => (ids[id] ||= el('div')),
  createElement: (t) => el(t),
  createTextNode: (s) => textNode(s),
  createDocumentFragment: () => el('#fragment'),
  querySelector: () => el('div'),
  body: el('body'),
};
document.getElementById('view-partner').value = HOSTILE[4];
document.getElementById('search').value = '';
const records = HOSTILE.map((h, i) => ({ index: i, timestamp: 1700000000 + i, hash: i === 3 ? h : 'ab'.repeat(32), payload: h, label: h }));
records.push({ index: 5, timestamp: 1700000005, hash: 'cd'.repeat(32), payload: 'plain', label: null });
const answer = (body) => ({ ok: true, status: 200, headers: { get: () => null }, json: () => Promise.resolve(body) });
const fetch = (url) => {
  log.fetched.push(String(url));
  if (String(url).includes('/api/health')) return Promise.resolve(answer({ status: 'ok', customers: 1, signature: 'ML-DSA-65' }));
  if (String(url).includes('/regenerate-key')) return Promise.resolve(answer({ raw_key: '<b>k</b>"><svg onload=alert(7)>' }));
  return Promise.resolve(answer(records));
};
const ctx = vm.createContext({
  document, fetch, console, setTimeout, clearTimeout,
  setInterval: () => 0, clearInterval: () => {},
  window: { open() {}, close() {}, location: { href: 'https://admin.example/internal-explorer' } },
  URL: { createObjectURL: () => 'blob:https://admin.example/1', revokeObjectURL() {} },
  Blob: function Blob() {},
});
for (const s of scripts) vm.runInContext(s, ctx);
setTimeout(() => {
  document.getElementById('search').fire('input');
  document.getElementById('from').value = '2023-11-14';
  document.getElementById('to').value = '2023-11-15';
  document.getElementById('filter-btn').fire('click');
  document.getElementById('rotate-slug').value = HOSTILE[1];
  document.getElementById('rotate-btn').fire('click');
  setTimeout(() => console.log(JSON.stringify({ hostile: HOSTILE, ...log })), 100);
}, 100);
