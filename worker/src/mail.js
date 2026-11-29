// Mail-related DNS checks: MX, PTR/FCrDNS, SPF (RFC 7208 evaluation limits), DKIM (common selectors),
// DMARC (RFC 7489, incl. sp= inheritance and external rua authorisation), MTA-STS, TLS-RPT and BIMI.
// Cloudflare Workers cannot open connections to port 25, so SMTP itself (banner/STARTTLS) is not tested.
//
// Budget: a Worker invocation may make ~50 subrequests. DoH queries are budgeted (SPF first, since its
// verdict depends on walking the whole include tree); DKIM selectors are sent as ONE pipelined
// DNS-over-TCP batch to a public resolver, so probing ~45 selectors costs a single connection.
import { registrableDomain } from './domain.js';
import { readCapped } from './ocsp.js';
import { readTLV, children, value, oid } from './der.js';
import { dnsTcpBatch } from './dnstcp.js';

const UA = 'Mozilla/5.0 (compatible; SSLChecker/1.0; +https://github30.github.io/opus55-ssl-checker/)';
const CF = 'https://cloudflare-dns.com/dns-query';
const GOOGLE = 'https://dns.google/resolve';

export const DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 'k2', 'k3', 's1', 's2', 's1024', 's2048',
  'dkim', 'mail', 'smtp', 'key1', 'key2', 'fm1', 'fm2', 'fm3', 'sig1', 'zoho', 'zmail', 'protonmail', 'protonmail2', 'protonmail3',
  'mxvault', 'everlytickey1', 'everlytickey2', 'hs1', 'hs2', 'mailjet', 'kl', 'kl2', 'ctct1', 'ctct2', 'mte1', 'zendesk1',
  'zendesk2', 'pm', 'mandrill', 'smtpapi', 'cm', 'dk', 'mx', 'mailo', 'x'];

// Hosting providers' shared suffixes: "foo.github.io" is not GitHub's mail domain.
const PRIVATE_SUFFIXES = new Set(['github.io', 'gitlab.io', 'workers.dev', 'pages.dev', 'r2.dev', 'vercel.app', 'netlify.app',
  'herokuapp.com', 'azurewebsites.net', 'azurestaticapps.net', 'cloudfront.net', 'amplifyapp.com', 'appspot.com', 'web.app',
  'firebaseapp.com', 'onrender.com', 'fly.dev', 'deno.dev', 'glitch.me', 'surge.sh', 'repl.co', 'ngrok.io', 'ngrok-free.app',
  'blogspot.com', 'wordpress.com', 'wixsite.com', 'myshopify.com', 'notion.site', 'webflow.io', 'hatenablog.com',
  'hatenablog.jp', 'sakura.ne.jp', 'xsrv.jp', 'lolipop.jp', 'fc2.com', 'supabase.co', 'translate.goog']);

export function mailOrgDomain(host) {
  const labels = host.toLowerCase().split('.');
  for (const n of [3, 2]) {
    if (labels.length > n && PRIVATE_SUFFIXES.has(labels.slice(-n).join('.'))) return labels.slice(-(n + 1)).join('.');
  }
  return registrableDomain(host);
}

/**
 * DoH client: Cloudflare first, Google on transport failure/SERVFAIL; at most 5 in flight (the timeout
 * starts once a slot is free) and a hard budget. Responses carry `err` when the answer is unknown.
 */
export function makeResolver(budget = 42, fetchImpl = fetch) {
  let used = 0;
  let active = 0;
  const waiters = [];
  const acquire = () => new Promise((res) => { if (active < 5) { active++; res(); } else waiters.push(res); });
  const release = () => { const w = waiters.shift(); if (w) w(); else active--; };
  async function one(base, name, type) {
    used++;
    await acquire();
    try {
      const r = await fetchImpl(`${base}?name=${encodeURIComponent(name)}&type=${type}`, {
        headers: { accept: 'application/dns-json' }, signal: AbortSignal.timeout(4000),
      });
      if (!r.ok) return { Status: -2 };
      const j = await r.json();
      j._via = base === GOOGLE ? 'google' : 'cf';
      return j;
    } catch { return { Status: -2 }; } finally { release(); }
  }
  const q = async (name, type) => {
    if (used >= budget) return { Status: -1, budget: true, err: true };
    let j = await one(CF, name, type);
    if ((j.Status === -2 || j.Status === 2) && used < budget) {
      const g = await one(GOOGLE, name, type);
      if (g.Status !== -2) j = g;
    }
    if (j.Status < 0 || j.Status === 2) j.err = true;
    return j;
  };
  q.used = () => used;
  return q;
}

/** Decode TXT RDATA as returned by a DoH JSON API. Cloudflare: quoted strings with \X and \DDD escapes; Google: verbatim. */
export function txtValue(data, via = 'cf') {
  const s = String(data);
  if (via === 'google' || !s.startsWith('"')) return s;
  let out = '';
  let i = 0;
  while (i < s.length) {
    if (s[i] !== '"') { i++; continue; }
    i++;
    while (i < s.length && s[i] !== '"') {
      if (s[i] === '\\' && /^\d{3}/.test(s.slice(i + 1, i + 4))) { out += String.fromCharCode(+s.slice(i + 1, i + 4)); i += 4; }
      else if (s[i] === '\\' && i + 1 < s.length) { out += s[i + 1]; i += 2; }
      else out += s[i++];
    }
    i++;
  }
  // \DDD produced raw bytes; re-decode as UTF-8 when that is valid
  if (!/[\u0080-ÿ]/.test(out)) return out;
  try { return new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(out, (c) => c.charCodeAt(0) & 255)); } catch { return out; }
}
const txts = (j) => (j && j.Answer ? j.Answer.filter((a) => a.type === 16).map((a) => txtValue(a.data, j._via)) : []);
const answers = (j, type) => (j && j.Answer ? j.Answer.filter((a) => a.type === type).map((a) => String(a.data).replace(/\.$/, '').toLowerCase()) : []);
const viaCname = (j) => !!(j && j.Answer && j.Answer.some((a) => a.type === 5));
const isSpf = (t) => /^v=spf1(\s|$)/i.test(t.trim());
const isQuotedSpf = (t) => /^\s*"\s*v=spf1(\s|")/i.test(t);
const isDmarc = (t) => /^v\s*=\s*DMARC1\s*(;|$)/i.test(t.trim());
const isQuotedDmarc = (t) => /^\s*"\s*v\s*=\s*DMARC1/i.test(t);

function isPrivate(ip) {
  if (ip.includes(':')) return /^(::1?$|f[cd]|fe[89ab])/i.test(ip);
  const [a, b] = ip.split('.').map(Number);
  return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
}

function mxRecords(j) {
  return (j && j.Answer ? j.Answer : []).filter((a) => a.type === 15).map((a) => {
    const [pref, host] = String(a.data).trim().split(/\s+/);
    return { pref: +pref, host: (host || '').replace(/\.$/, '').toLowerCase() };
  }).sort((a, b) => a.pref - b.pref);
}
const isNullMx = (recs) => recs.length === 1 && (recs[0].host === '' || recs[0].host === '.');

// ---------------- MX ----------------
async function checkMx(dns, domain, j) {
  const out = { status: j.Status, nxdomain: j.Status === 3, dnsError: !!j.err, records: [], nullMx: false, implicit: false };
  if (j.err) return out;
  const recs = mxRecords(j);
  if (isNullMx(recs)) { out.nullMx = true; return out; }
  if (!recs.length) {
    if (out.nxdomain) return out;
    const a = await dns(domain, 'A');
    out.implicit = a.err ? null : answers(a, 1).length > 0;
    return out;
  }
  out.records = recs.slice(0, 10);
  await Promise.all(out.records.slice(0, 3).map(async (r) => {
    if (/^\d+\.\d+\.\d+\.\d+$/.test(r.host)) { r.ipLiteral = true; return; }
    const a = await dns(r.host, 'A');
    if (a.err) { r.dnsError = true; r.resolvable = null; return; }
    r.cname = viaCname(a);
    r.ips = answers(a, 1);
    if (!r.ips.length) {
      const aaaa = await dns(r.host, 'AAAA');
      if (aaaa.err) { r.dnsError = true; r.resolvable = null; return; }
      r.ips = answers(aaaa, 28);
    }
    r.resolvable = r.ips.length > 0;
    r.private = r.ips.some(isPrivate);
  }));
  const primary = out.records.find((r) => r.ips && r.ips.some((x) => !x.includes(':')));
  if (primary) {
    const ip = primary.ips.find((x) => !x.includes(':'));
    const ptrJ = await dns(`${ip.split('.').reverse().join('.')}.in-addr.arpa`, 'PTR');
    if (!ptrJ.err) {
      const ptr = answers(ptrJ, 12)[0] || null;
      out.ptr = { ip, host: primary.host, ptr };
      if (ptr) {
        const back = await dns(ptr, 'A');
        if (!back.err) out.ptr.fcrdns = answers(back, 1).includes(ip);
      }
    }
  }
  return out;
}

// ---------------- SPF ----------------
const MECH = /^([+\-~?]?)(all|include|a|mx|ptr|ip4|ip6|exists)(:[^/]*)?((?:\/\d{1,3})?(?:\/\/\d{1,3})?)$/i;
const IP4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function validMech(m) {
  const { name, arg, hasArg, cidr } = m;
  const c4 = /^\/(\d{1,3})/.exec(cidr || '');
  const c6 = /\/\/(\d{1,3})$/.exec(cidr || '');
  if (hasArg && !arg) return false;
  switch (name) {
    case 'all': return !hasArg && !cidr;
    case 'include': case 'exists': return !!arg && !cidr;
    case 'ptr': return !cidr;
    case 'a': case 'mx': return (!c4 || +c4[1] <= 32) && (!c6 || +c6[1] <= 128);
    case 'ip4': {
      const ip = IP4.exec(arg || '');
      return !!ip && ip.slice(1).every((o) => +o <= 255) && !c6 && (!c4 || +c4[1] <= 32);
    }
    case 'ip6': return !!arg && arg.includes(':') && /^[0-9a-f:.]+$/i.test(arg) && !c6 && (!c4 || +c4[1] <= 128);
    default: return false;
  }
}

export function parseSpfTerms(record) {
  const terms = record.trim().split(/\s+/).slice(1);
  const out = { mechanisms: [], redirect: null, errors: [] };
  for (const t of terms) {
    if (!t) continue;
    const mod = /^(redirect|exp)=(.*)$/i.exec(t);
    if (mod) {
      if (!mod[2]) out.errors.push(t);
      else if (mod[1].toLowerCase() === 'redirect') { if (out.redirect) out.errors.push(t); else out.redirect = mod[2]; }
      continue;
    }
    if (/^[a-z][a-z0-9_.-]*=/i.test(t)) continue; // unknown modifiers are ignored (RFC 7208 §6)
    const m = MECH.exec(t);
    if (!m) { out.errors.push(t); continue; }
    const mech = { q: m[1] || '+', name: m[2].toLowerCase(), hasArg: m[3] !== undefined, arg: m[3] ? m[3].slice(1) : null, cidr: m[4] || null, raw: t };
    if (!validMech(mech)) { out.errors.push(t); continue; }
    out.mechanisms.push(mech);
  }
  return out;
}

/**
 * Walk the SPF tree like an evaluator would: every include/redirect evaluation counts toward the
 * 10-lookup limit (shared includes count each time), loops are errors, and the effective "all"
 * comes from the end of the redirect chain.
 */
export async function checkSpf(dns, domain, topJ, { maxFetch = 18 } = {}) {
  const out = { records: [], quoted: false, lookups: 0, missing: [], syntax: [], loops: [], nestedPassAll: [], ptr: false,
    macros: false, incomplete: false, dnsError: false, all: null, allVia: null, includes: [] };
  const j = topJ || await dns(domain, 'TXT');
  if (j.err) { out.dnsError = true; return out; }
  const all = txts(j);
  out.records = all.filter(isSpf);
  out.quoted = !out.records.length && all.some(isQuotedSpf);
  if (out.records.length !== 1) return out;
  out.record = out.records[0];

  const cache = new Map();
  let fetches = 0;
  let walks = 0;
  const fetchSpf = (d) => {
    if (!cache.has(d)) {
      cache.set(d, (async () => {
        if (fetches >= maxFetch) return { status: 'budget' };
        fetches++;
        const r = await dns(d, 'TXT');
        if (r.err) return { status: r.budget ? 'budget' : 'error' };
        const recs = txts(r).filter(isSpf);
        return recs.length === 1 ? { status: 'ok', rec: recs[0] } : { status: recs.length ? 'multiple' : 'none' };
      })());
    }
    return cache.get(d);
  };
  const follow = async (target, path, depth) => {
    if (/%\{/.test(target)) { out.macros = true; return null; }
    if (path.has(target)) { out.loops.push(target); return null; }
    if (out.lookups > 10) return null; // already a permerror: stop spending budget
    if (depth >= 10 || ++walks > 60) { out.incomplete = true; return null; }
    const r = await fetchSpf(target);
    if (r.status === 'budget') { out.incomplete = true; return null; }
    if (r.status === 'error') { out.dnsError = true; return null; }
    if (r.status !== 'ok') { out.missing.push(target); return null; }
    return walk(target, r.rec, new Set([...path, target]), depth + 1);
  };
  async function walk(dom, rec, path, depth) {
    const p = parseSpfTerms(rec);
    if (p.errors.length) out.syntax.push(...p.errors.map((e) => (depth ? `${dom}: ${e}` : e)));
    let allQ = null;
    for (const m of p.mechanisms) {
      if (m.name === 'all') { if (allQ === null) allQ = m.q; continue; }
      if (['include', 'a', 'mx', 'ptr', 'exists'].includes(m.name)) out.lookups++;
      if (m.name === 'ptr') out.ptr = true;
      if (m.arg && /%\{/.test(m.arg)) out.macros = true;
      if (m.name === 'include') {
        const target = m.arg.toLowerCase().replace(/\.$/, '');
        if (depth === 0) out.includes.push(target);
        const sub = await follow(target, path, depth);
        if (sub && sub.all === '+') out.nestedPassAll.push(target);
      }
    }
    if (allQ === null && p.redirect) {
      out.lookups++;
      const target = p.redirect.toLowerCase().replace(/\.$/, '');
      const sub = await follow(target, path, depth);
      return { all: sub ? sub.all : null, via: sub ? (sub.via || target) : target };
    }
    return { all: allQ, via: null };
  }
  const res = await walk(domain, out.record, new Set([domain.toLowerCase()]), 0);
  out.all = res.all ? `${res.all}all` : null;
  out.allVia = res.via;
  out.hasRedirect = !!parseSpfTerms(out.record).redirect;
  // "v=spf1 -all" and nothing else = this domain sends no mail at all.
  out.nonSending = /^v=spf1\s+-all\s*$/i.test(out.record.trim());
  return out;
}

// ---------------- DKIM ----------------
function b64(s) {
  const bin = atob(s.replace(/\s+/g, ''));
  const u = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
  return u;
}

export function parseDkim(record) {
  const tags = {};
  for (const part of record.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    tags[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).trim();
  }
  const out = { keyType: (tags.k || 'rsa').toLowerCase(), testing: /(^|:)\s*y\s*(:|$)/.test(tags.t || ''), revoked: false, bits: null };
  if (tags.v && tags.v !== 'DKIM1') out.error = 'bad version';
  if (!('p' in tags)) { out.error = 'missing p='; return out; }
  if (tags.p.replace(/\s+/g, '') === '') { out.revoked = true; return out; }
  try {
    const der = b64(tags.p);
    if (out.keyType === 'ed25519') {
      // RFC 8463: the raw 32-byte key, not an SPKI structure
      if (der.length === 32) out.bits = 256; else out.error = 'invalid ed25519 key';
      return out;
    }
    if (out.keyType !== 'rsa') { out.error = `unsupported k=${out.keyType}`; return out; }
    let top = readTLV(der);
    let kids = children(der, top);
    let rsa = der;
    if (kids[0] && kids[0].tag === 0x30 && kids[1] && kids[1].tag === 0x03) {
      if (oid(der, children(der, kids[0])[0]) !== '1.2.840.113549.1.1.1') { out.error = 'unsupported key'; return out; }
      rsa = value(der, kids[1]).subarray(1);
      top = readTLV(rsa);
      kids = children(rsa, top);
    }
    let n = value(rsa, kids[0]);
    let i = 0;
    while (i < n.length && n[i] === 0) i++;
    n = n.subarray(i);
    out.bits = n.length ? (n.length - 1) * 8 + (32 - Math.clz32(n[0])) : 0;
  } catch { out.error = 'invalid key'; }
  return out;
}

const isDkimRecord = (t) => /(^|;)\s*(v\s*=\s*DKIM1|p\s*=)/i.test(t);

/** results: Map<index, {ok:boolean, txts?:string[]}> aligned with `selectors`. */
export function summariseDkim(selectors, results) {
  const found = [];
  let probed = 0;
  let failed = 0;
  selectors.forEach((sel, i) => {
    const r = results.get(i);
    if (!r || !r.ok) { failed++; return; }
    probed++;
    const rec = r.txts.find(isDkimRecord);
    if (rec) found.push({ selector: sel, record: rec, ...parseDkim(rec) });
  });
  // A wildcard (*._domainkey) answers (almost) every selector with the same record.
  if (found.length >= 5 && found.length >= probed * 0.8) {
    const counts = new Map();
    for (const f of found) counts.set(f.record, (counts.get(f.record) || 0) + 1);
    const [rec, n] = [...counts.entries()].sort((a, b) => b[1] - a[1])[0];
    if (n >= probed * 0.8) {
      const w = found.find((f) => f.record === rec);
      return { probed, failed, incomplete: false, wildcard: true, selectors: [{ ...w, selector: '*' }] };
    }
  }
  return { probed, failed, incomplete: failed > 0 && found.length === 0, selectors: found };
}

async function checkDkim(connect, dns, domain, extra) {
  const selectors = [...new Set([...extra, ...DKIM_SELECTORS])];
  const names = selectors.map((s) => `${s}._domainkey.${domain}`);
  const results = new Map();
  if (connect) {
    const batch = await dnsTcpBatch(connect, '8.8.8.8', names.map((name) => ({ name, type: 16 })), 7000).catch(() => new Map());
    for (const [i, r] of batch) {
      results.set(i, r.rcode === 'NOERROR' || r.rcode === 'NXDOMAIN'
        ? { ok: true, txts: r.answers.filter((a) => a.type === 16).map((a) => a.data) }
        : { ok: false });
    }
  }
  // Fallback for anything the batch did not answer (e.g. TCP unavailable): DoH for custom + top selectors.
  const missing = selectors.map((_, i) => i).filter((i) => !results.has(i)).slice(0, extra.length + 6);
  await Promise.all(missing.map(async (i) => {
    const j = await dns(names[i], 'TXT');
    results.set(i, j.err ? { ok: false } : { ok: true, txts: txts(j) });
  }));
  const out = summariseDkim(selectors, results);
  out.custom = extra;
  out.via = connect && results.size ? 'tcp' : 'doh';
  return out;
}

// ---------------- DMARC ----------------
export function parseDmarc(record) {
  const parts = record.split(';').map((p) => p.trim()).filter(Boolean);
  const tags = {};
  const fatal = [];
  const warnings = [];
  parts.forEach((p, i) => {
    const eq = p.indexOf('=');
    if (eq < 0) { warnings.push(p); return; }
    const k = p.slice(0, eq).trim().toLowerCase();
    const v = p.slice(eq + 1).trim();
    if (i === 0 && (k !== 'v' || v !== 'DMARC1')) fatal.push('v=DMARC1 must come first');
    if (!(k in tags)) tags[k] = v;
  });
  if (!tags.p) fatal.push('p= is required');
  else if (!/^(none|quarantine|reject)$/i.test(tags.p)) fatal.push(`p=${tags.p}`);
  // RFC 7489 §6.3: other malformed tags are ignored — the policy still applies, so these are warnings.
  if (tags.sp && !/^(none|quarantine|reject)$/i.test(tags.sp)) warnings.push(`sp=${tags.sp}`);
  if (tags.pct && !(/^\d+$/.test(tags.pct) && +tags.pct <= 100)) warnings.push(`pct=${tags.pct}`);
  for (const k of ['adkim', 'aspf']) if (tags[k] && !/^[rs]$/i.test(tags[k])) warnings.push(`${k}=${tags[k]}`);
  const uris = (s) => (s || '').split(',').map((x) => x.trim()).filter(Boolean);
  const valid = (u) => /^mailto:[^@\s,]+@[^@\s,]+$/i.test(u.replace(/!\d+[kmgt]?$/i, ''));
  for (const k of ['rua', 'ruf']) for (const u of uris(tags[k])) if (!valid(u)) warnings.push(`${k}=${u}`);
  const policy = /^(none|quarantine|reject)$/i.test(tags.p || '') ? tags.p.toLowerCase() : null;
  const sp = /^(none|quarantine|reject)$/i.test(tags.sp || '') ? tags.sp.toLowerCase() : null;
  return {
    tags,
    errors: fatal,
    warnings,
    policy,
    subdomainPolicy: sp || policy,
    pct: /^\d+$/.test(tags.pct || '') ? Math.min(100, +tags.pct) : 100,
    rua: uris(tags.rua).filter(valid).map((u) => u.replace(/^mailto:/i, '').replace(/!\d+[kmgt]?$/i, '')),
  };
}

async function checkDmarc(dns, domain, org, preJ) {
  let j = preJ || await dns(`_dmarc.${domain}`, 'TXT');
  if (j.err) return { dnsError: true, records: [] };
  let all = txts(j);
  let recs = all.filter(isDmarc);
  let source = domain;
  if (!recs.length && !all.some(isQuotedDmarc) && org !== domain) {
    j = await dns(`_dmarc.${org}`, 'TXT');
    if (j.err) return { dnsError: true, records: [] };
    all = txts(j);
    recs = all.filter(isDmarc);
    source = org;
  }
  const out = { records: recs, source, inherited: source !== domain && recs.length > 0, quoted: !recs.length && all.some(isQuotedDmarc) };
  if (recs.length !== 1) return out;
  Object.assign(out, { record: recs[0], ...parseDmarc(recs[0]) });
  out.effectivePolicy = out.inherited ? out.subdomainPolicy : out.policy;
  // External report destinations must publish <domain>._report._dmarc.<dest> (RFC 7489 §7.1)
  out.ruaAuth = [];
  const external = [...new Set(out.rua.map((a) => a.split('@')[1]?.toLowerCase())
    .filter((d) => d && registrableDomain(d) !== registrableDomain(source)))].slice(0, 2);
  for (const dest of external) {
    const a = await dns(`${source}._report._dmarc.${dest}`, 'TXT');
    if (a.err) continue; // unknown is not the same as unauthorised
    out.ruaAuth.push({ domain: dest, authorized: txts(a).some(isDmarc) });
  }
  return out;
}

// ---------------- MTA-STS / TLS-RPT / BIMI ----------------
export function parseMtaSts(text) {
  const fields = {};
  const mx = [];
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*([a-z_]+)\s*:\s*(.*?)\s*$/i.exec(line);
    if (!m) continue;
    const k = m[1].toLowerCase();
    if (k === 'mx') mx.push(m[2].toLowerCase());
    else if (!(k in fields)) fields[k] = m[2];
  }
  const out = { version: fields.version || null, mode: fields.mode || null, maxAge: fields.max_age || null, mx, errors: [] };
  if (out.version !== 'STSv1') out.errors.push('version');
  if (!/^(enforce|testing|none)$/.test(out.mode || '')) out.errors.push('mode');
  if (!/^\d+$/.test(out.maxAge || '')) out.errors.push('max_age');
  if (out.mode !== 'none' && !mx.length) out.errors.push('mx');
  return out;
}

export const mxMatches = (pattern, host) => (pattern.startsWith('*.')
  ? host.endsWith(pattern.slice(1)) && host.split('.').length === pattern.split('.').length
  : pattern === host);

async function checkMtaSts(dns, domain, mxHosts) {
  const j = await dns(`_mta-sts.${domain}`, 'TXT');
  if (j.err) return { dnsError: true, txt: null };
  const rec = txts(j).find((t) => /^v=STSv1/i.test(t.trim())) || null;
  if (!rec) return { txt: null };
  const out = { txt: rec };
  try {
    const r = await fetch(`https://mta-sts.${domain}/.well-known/mta-sts.txt`, {
      redirect: 'manual', headers: { 'user-agent': UA }, signal: AbortSignal.timeout(6000),
    });
    if (!r.ok) { r.body?.cancel().catch(() => {}); out.fetchError = `HTTP ${r.status}`; return out; }
    out.contentTypeOk = /^text\/plain\b/i.test(r.headers.get('content-type') || '');
    const policy = parseMtaSts(new TextDecoder().decode(await readCapped(r, 64 * 1024)));
    out.policy = policy;
    out.uncovered = policy.mode === 'none' ? [] : mxHosts.filter((h) => !policy.mx.some((p) => mxMatches(p, h)));
  } catch (e) {
    out.fetchError = /too large/.test(String(e.message)) ? 'too large' : 'unreachable or invalid certificate';
  }
  return out;
}

async function txtStartingWith(dns, name, re) {
  const j = await dns(name, 'TXT');
  if (j.err) return null;
  return txts(j).find((t) => re.test(t.trim())) || null;
}

// ---------------- entry ----------------
export async function checkMail(host, { selectors = [], connect = null, dns = makeResolver() } = {}) {
  const started = Date.now();
  const org = mailOrgDomain(host);
  // Decide the mail domain from cheap answers first: a host with its own MX, SPF or DMARC is checked as-is
  // (e.g. sending-only subdomains); a "www" that just CNAMEs to the apex uses the organisational domain.
  const [hostMx, hostTxt, hostDmarc] = await Promise.all([
    dns(host, 'MX'), dns(host, 'TXT'), org !== host ? dns(`_dmarc.${host}`, 'TXT') : Promise.resolve(null),
  ]);
  const ownMx = !hostMx.err && !viaCname(hostMx) && mxRecords(hostMx).length > 0;
  const ownSpf = !hostTxt.err && !viaCname(hostTxt) && txts(hostTxt).some((t) => isSpf(t) || isQuotedSpf(t));
  const ownDmarc = !!hostDmarc && !hostDmarc.err && txts(hostDmarc).some((t) => isDmarc(t) || isQuotedDmarc(t));
  let domain = host;
  let mxJ = hostMx;
  let txtJ = hostTxt;
  if (org !== host && !ownMx && !ownSpf && !ownDmarc) {
    domain = org;
    [mxJ, txtJ] = await Promise.all([dns(org, 'MX'), dns(org, 'TXT')]);
  }
  const mxHosts = mxJ.err ? [] : mxRecords(mxJ).map((r) => r.host).filter((h) => h && h !== '.');

  // SPF first so its include tree gets the budget it needs; DKIM runs on its own TCP connection meanwhile.
  const dkimP = checkDkim(connect, dns, domain, selectors);
  const spf = await checkSpf(dns, domain, txtJ);
  const [mx, dmarc, mtaSts, tlsRpt, bimi, dkim] = await Promise.all([
    checkMx(dns, domain, mxJ),
    checkDmarc(dns, domain, org, domain === host ? hostDmarc : null),
    checkMtaSts(dns, domain, mxHosts),
    txtStartingWith(dns, `_smtp._tls.${domain}`, /^v=TLSRPTv1/i),
    txtStartingWith(dns, `default._bimi.${domain}`, /^v=BIMI1/i),
    dkimP,
  ]);
  return {
    host, domain, checkedAt: new Date().toISOString(),
    mx, spf, dmarc, dkim, mtaSts, tlsRpt, bimi,
    smtpTested: false,
    queries: dns.used(),
    ms: Date.now() - started,
  };
}
