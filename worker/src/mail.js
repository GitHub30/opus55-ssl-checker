// Mail-related DNS checks: MX, PTR/FCrDNS, SPF (with RFC 7208 lookup limits), DKIM (common selectors),
// DMARC (incl. external report authorisation), MTA-STS, TLS-RPT and BIMI.
// Note: Cloudflare Workers cannot open connections to port 25, so SMTP itself (banner/STARTTLS) is not tested.
import { registrableDomain } from './domain.js';
import { readCapped } from './ocsp.js';
import { readTLV, children, value, oid } from './der.js';

const UA = 'Mozilla/5.0 (compatible; SSLChecker/1.0; +https://github30.github.io/opus55-ssl-checker/)';
const RESOLVERS = ['https://cloudflare-dns.com/dns-query', 'https://dns.google/resolve'];

export const DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 'k2', 's1', 's2', 'dkim', 'mail',
  'smtp', 'key1', 'fm1', 'sig1', 'zoho', 'protonmail', 'mxvault', 'everlytickey1'];

/** DoH client with a per-request subrequest budget (Workers allow 50 subrequests per invocation). */
export function makeResolver(budget = 46) {
  let used = 0;
  let rr = 0;
  const q = async (name, type) => {
    if (used >= budget) return { Status: -1, budget: true };
    used++;
    const base = RESOLVERS[rr++ % RESOLVERS.length];
    try {
      const r = await fetch(`${base}?name=${encodeURIComponent(name)}&type=${type}`, {
        headers: { accept: 'application/dns-json' }, signal: AbortSignal.timeout(4000),
      });
      if (!r.ok) return { Status: -2 };
      return await r.json();
    } catch { return { Status: -2 }; }
  };
  q.used = () => used;
  q.exhausted = () => used >= budget;
  return q;
}

/** Join the quoted character-strings of a TXT RDATA ("a" "b" → ab). */
export function txtValue(data) {
  const parts = String(data).match(/"((?:[^"\\]|\\.)*)"/g);
  if (!parts) return String(data);
  return parts.map((p) => p.slice(1, -1).replace(/\\(.)/g, '$1')).join('');
}
const txts = (j) => (j.Answer || []).filter((a) => a.type === 16).map((a) => txtValue(a.data));
const answers = (j, type) => (j.Answer || []).filter((a) => a.type === type).map((a) => String(a.data).replace(/\.$/, '').toLowerCase());

function isPrivate(ip) {
  if (ip.includes(':')) return /^(::1?$|f[cd]|fe[89ab])/i.test(ip);
  const [a, b] = ip.split('.').map(Number);
  return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
}

// ---------------- MX ----------------
async function checkMx(dns, domain) {
  const j = await dns(domain, 'MX');
  const out = { status: j.Status, nxdomain: j.Status === 3, viaCname: (j.Answer || []).some((a) => a.type === 5), records: [], nullMx: false, implicit: false };
  const recs = (j.Answer || []).filter((a) => a.type === 15).map((a) => {
    const [pref, host] = String(a.data).trim().split(/\s+/);
    return { pref: +pref, host: (host || '').replace(/\.$/, '').toLowerCase() };
  }).sort((a, b) => a.pref - b.pref);
  if (recs.length === 1 && (recs[0].host === '' || recs[0].host === '.')) { out.nullMx = true; return out; }
  if (!recs.length) {
    const a = await dns(domain, 'A');
    out.implicit = answers(a, 1).length > 0;
    return out;
  }
  out.records = recs.slice(0, 10);
  await Promise.all(out.records.slice(0, 3).map(async (r) => {
    if (/^\d+\.\d+\.\d+\.\d+$/.test(r.host)) { r.ipLiteral = true; return; }
    const a = await dns(r.host, 'A');
    r.cname = (a.Answer || []).some((x) => x.type === 5);
    r.ips = answers(a, 1);
    if (!r.ips.length) {
      const aaaa = await dns(r.host, 'AAAA');
      r.ips = answers(aaaa, 28);
    }
    r.resolvable = r.ips.length > 0;
    r.private = r.ips.some(isPrivate);
  }));
  // Reverse DNS + forward-confirmed reverse DNS for the primary MX's first IPv4 address.
  const primary = out.records.find((r) => r.ips && r.ips.some((x) => !x.includes(':')));
  if (primary) {
    const ip = primary.ips.find((x) => !x.includes(':'));
    const ptrJ = await dns(`${ip.split('.').reverse().join('.')}.in-addr.arpa`, 'PTR');
    const ptr = answers(ptrJ, 12)[0] || null;
    out.ptr = { ip, host: primary.host, ptr };
    if (ptr) {
      const back = await dns(ptr, 'A');
      out.ptr.fcrdns = answers(back, 1).includes(ip);
    }
  }
  return out;
}

// ---------------- SPF ----------------
const MECH = /^([+\-~?]?)(all|include|a|mx|ptr|ip4|ip6|exists)(?::(.*?))?(\/\d{1,3}(?:\/\/\d{1,3})?)?$/i;
const MOD = /^(redirect|exp)=(.+)$/i;
const IP4 = /^(\d{1,3})(\.\d{1,3}){3}(\/\d{1,2})?$/;

export function parseSpfTerms(record) {
  const terms = record.trim().split(/\s+/).slice(1);
  const out = { mechanisms: [], redirect: null, errors: [] };
  for (const t of terms) {
    if (!t) continue;
    const mod = MOD.exec(t);
    if (mod) { if (mod[1].toLowerCase() === 'redirect') out.redirect = mod[2]; continue; }
    if (/^[a-z][a-z0-9_.-]*=/i.test(t)) continue; // unknown modifiers are ignored (RFC 7208 §6)
    const m = MECH.exec(t);
    if (!m) { out.errors.push(t); continue; }
    const mech = { q: m[1] || '+', name: m[2].toLowerCase(), arg: m[3] || null, cidr: m[4] || null, raw: t };
    if (mech.name === 'ip4' && !IP4.test(`${mech.arg || ''}${mech.cidr || ''}`)) { out.errors.push(t); continue; }
    if (mech.name === 'ip6' && !/^[0-9a-f:.]+$/i.test(mech.arg || '')) { out.errors.push(t); continue; }
    if (['include', 'exists'].includes(mech.name) && !mech.arg) { out.errors.push(t); continue; }
    out.mechanisms.push(mech);
  }
  return out;
}

async function checkSpf(dns, domain) {
  const top = await dns(domain, 'TXT');
  const records = txts(top).filter((t) => /^v=spf1(\s|$)/i.test(t.trim()));
  const out = { records, lookups: 0, voids: [], missing: [], syntax: [], ptr: false, incomplete: false, all: null, includes: [] };
  if (records.length !== 1) return out;
  out.record = records[0];
  let fetched = 0;
  const seen = new Set();

  async function walk(dom, rec, depth) {
    const p = parseSpfTerms(rec);
    if (p.errors.length) out.syntax.push(...p.errors.map((e) => (depth ? `${dom}: ${e}` : e)));
    let hasAll = false;
    for (const m of p.mechanisms) {
      if (m.name === 'all') { hasAll = true; if (depth === 0) out.all = `${m.q}all`; } // bare "all" == "+all"
      if (['include', 'a', 'mx', 'ptr', 'exists'].includes(m.name)) out.lookups++;
      if (m.name === 'ptr') out.ptr = true;
      if (m.name === 'include') {
        const target = m.arg.toLowerCase();
        if (depth === 0) out.includes.push(target);
        if (/%\{/.test(target)) continue; // macro: cannot evaluate statically
        if (seen.has(target) || depth >= 9) continue;
        seen.add(target);
        if (fetched >= 10) { out.incomplete = true; continue; }
        fetched++;
        const j = await dns(target, 'TXT');
        if (j.budget || j.Status < 0) { out.incomplete = true; continue; }
        const sub = txts(j).filter((t) => /^v=spf1(\s|$)/i.test(t.trim()));
        if (j.Status === 3 || !(j.Answer || []).length) out.voids.push(target);
        if (sub.length !== 1) { out.missing.push(target); continue; }
        await walk(target, sub[0], depth + 1);
      }
    }
    if (p.redirect && !hasAll) {
      out.lookups++;
      const target = p.redirect.toLowerCase();
      if (!seen.has(target) && fetched < 10 && !/%\{/.test(target)) {
        seen.add(target);
        fetched++;
        const j = await dns(target, 'TXT');
        const sub = txts(j).filter((t) => /^v=spf1(\s|$)/i.test(t.trim()));
        if (sub.length !== 1) out.missing.push(target);
        else {
          await walk(target, sub[0], depth + 1);
          if (depth === 0 && !out.all) out.all = `redirect=${target}`;
        }
      }
    }
  }
  await walk(domain, out.record, 0);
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
  const out = { keyType: (tags.k || 'rsa').toLowerCase(), testing: /(^|:)y(:|$)/.test(tags.t || ''), revoked: false, bits: null };
  if (tags.v && tags.v !== 'DKIM1') out.error = 'bad version';
  if (!('p' in tags)) { out.error = 'missing p='; return out; }
  if (tags.p === '') { out.revoked = true; return out; }
  try {
    const der = b64(tags.p);
    if (out.keyType === 'ed25519') { out.bits = der.length === 32 ? 256 : null; return out; }
    // SubjectPublicKeyInfo, or bare PKCS#1 RSAPublicKey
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

async function checkDkim(dns, domain, extra = []) {
  const selectors = [...new Set([...extra, ...DKIM_SELECTORS])];
  const found = [];
  let incomplete = false;
  await Promise.all(selectors.map(async (sel) => {
    const j = await dns(`${sel}._domainkey.${domain}`, 'TXT');
    if (j.budget || j.Status < 0) incomplete = true;
    const recs = txts(j).filter((t) => /(^|;)\s*(v=DKIM1|p=)/i.test(t));
    if (recs.length) found.push({ selector: sel, record: recs[0], ...parseDkim(recs[0]), custom: extra.includes(sel) });
  }));
  found.sort((a, b) => selectors.indexOf(a.selector) - selectors.indexOf(b.selector));
  // A wildcard (*._domainkey) answers every selector with the same record — usually "v=DKIM1; p=" to disable DKIM.
  if (found.length >= 5 && found.length === selectors.length && found.every((f) => f.record === found[0].record)) {
    return { probed: selectors.length, wildcard: true, selectors: [{ ...found[0], selector: '*' }] };
  }
  return { probed: selectors.length, selectors: found, incomplete };
}

// ---------------- DMARC ----------------
export function parseDmarc(record) {
  const parts = record.split(';').map((p) => p.trim()).filter(Boolean);
  const tags = {};
  const errors = [];
  parts.forEach((p, i) => {
    const eq = p.indexOf('=');
    if (eq < 0) { errors.push(p); return; }
    const k = p.slice(0, eq).trim().toLowerCase();
    const v = p.slice(eq + 1).trim();
    if (i === 0 && (k !== 'v' || v !== 'DMARC1')) errors.push('v=DMARC1 must come first');
    tags[k] = v;
  });
  if (!tags.p) errors.push('p= is required');
  else if (!/^(none|quarantine|reject)$/i.test(tags.p)) errors.push(`p=${tags.p}`);
  if (tags.sp && !/^(none|quarantine|reject)$/i.test(tags.sp)) errors.push(`sp=${tags.sp}`);
  if (tags.pct && !(/^\d+$/.test(tags.pct) && +tags.pct <= 100)) errors.push(`pct=${tags.pct}`);
  for (const k of ['adkim', 'aspf']) if (tags[k] && !/^[rs]$/i.test(tags[k])) errors.push(`${k}=${tags[k]}`);
  const uris = (s) => (s || '').split(',').map((x) => x.trim()).filter(Boolean);
  for (const k of ['rua', 'ruf']) for (const u of uris(tags[k])) if (!/^mailto:[^@\s]+@[^@\s]+$/i.test(u.replace(/!\d+[kmgt]?$/i, ''))) errors.push(`${k}=${u}`);
  return {
    tags,
    errors,
    policy: (tags.p || '').toLowerCase() || null,
    pct: tags.pct ? +tags.pct : 100,
    rua: uris(tags.rua).map((u) => u.replace(/^mailto:/i, '').replace(/!\d+[kmgt]?$/i, '')),
  };
}

async function checkDmarc(dns, domain) {
  let source = domain;
  let j = await dns(`_dmarc.${domain}`, 'TXT');
  let recs = txts(j).filter((t) => /^v\s*=\s*DMARC1/i.test(t.trim()));
  const org = registrableDomain(domain);
  if (!recs.length && org !== domain) {
    j = await dns(`_dmarc.${org}`, 'TXT');
    recs = txts(j).filter((t) => /^v\s*=\s*DMARC1/i.test(t.trim()));
    source = org;
  }
  const out = { records: recs, source, inherited: source !== domain && recs.length > 0 };
  if (recs.length !== 1) return out;
  Object.assign(out, { record: recs[0], ...parseDmarc(recs[0]) });
  // External report destinations must publish <domain>._report._dmarc.<dest> (RFC 7489 §7.1)
  out.ruaAuth = [];
  const external = [...new Set(out.rua.map((a) => a.split('@')[1]?.toLowerCase()).filter((d) => d && registrableDomain(d) !== registrableDomain(source)))].slice(0, 2);
  for (const dest of external) {
    const a = await dns(`${source}._report._dmarc.${dest}`, 'TXT');
    if (a.budget) continue;
    out.ruaAuth.push({ domain: dest, authorized: txts(a).some((t) => /^v\s*=\s*DMARC1/i.test(t.trim())) });
  }
  return out;
}

// ---------------- MTA-STS / TLS-RPT / BIMI ----------------
export function parseMtaSts(text) {
  const out = { mx: [], errors: [] };
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*([a-z_]+)\s*:\s*(.*?)\s*$/i.exec(line);
    if (!m) continue;
    const k = m[1].toLowerCase();
    if (k === 'mx') out.mx.push(m[2].toLowerCase());
    else out[k] = m[2];
  }
  if (out.version !== 'STSv1') out.errors.push('version');
  if (!/^(enforce|testing|none)$/.test(out.mode || '')) out.errors.push('mode');
  if (!/^\d+$/.test(out.max_age || '')) out.errors.push('max_age');
  if (out.mode !== 'none' && !out.mx.length) out.errors.push('mx');
  return out;
}

export const mxMatches = (pattern, host) => (pattern.startsWith('*.')
  ? host.endsWith(pattern.slice(1)) && host.split('.').length === pattern.split('.').length
  : pattern === host);

async function checkMtaSts(dns, domain, mxHosts) {
  const j = await dns(`_mta-sts.${domain}`, 'TXT');
  const rec = txts(j).find((t) => /^v=STSv1/i.test(t.trim())) || null;
  if (!rec) return { txt: null };
  const out = { txt: rec };
  try {
    const r = await fetch(`https://mta-sts.${domain}/.well-known/mta-sts.txt`, {
      redirect: 'manual', headers: { 'user-agent': UA }, signal: AbortSignal.timeout(6000),
    });
    if (!r.ok) { r.body?.cancel().catch(() => {}); out.fetchError = `HTTP ${r.status}`; return out; }
    const policy = parseMtaSts(new TextDecoder().decode(await readCapped(r, 64 * 1024)));
    out.policy = policy;
    out.uncovered = mxHosts.filter((h) => !policy.mx.some((p) => mxMatches(p, h)));
  } catch (e) {
    out.fetchError = /too large/.test(String(e.message)) ? 'too large' : 'unreachable or invalid certificate';
  }
  return out;
}

async function txtStartingWith(dns, name, re) {
  const j = await dns(name, 'TXT');
  return txts(j).find((t) => re.test(t.trim())) || null;
}

// ---------------- entry ----------------
export async function checkMail(host, { selectors = [] } = {}) {
  const dns = makeResolver();
  const started = Date.now();
  // Mail is usually handled by the registrable domain; use the host itself if it has its own MX.
  let domain = host;
  let mx = await checkMx(dns, host);
  const org = registrableDomain(host);
  // Hosts like "www" usually CNAME to the apex; their MX/TXT are really the registrable domain's.
  if (org !== host && ((!mx.records.length && !mx.nullMx) || mx.viaCname)) {
    domain = org;
    mx = await checkMx(dns, org);
  }
  const mxHosts = mx.records.map((r) => r.host);
  // DKIM/DMARC etc. first: SPF trees can be large and get whatever budget is left (flagged incomplete if cut short).
  const [dmarc, dkim, mtaSts, tlsRpt, bimi] = await Promise.all([
    checkDmarc(dns, domain),
    checkDkim(dns, domain, selectors),
    checkMtaSts(dns, domain, mxHosts),
    txtStartingWith(dns, `_smtp._tls.${domain}`, /^v=TLSRPTv1/i),
    txtStartingWith(dns, `default._bimi.${domain}`, /^v=BIMI1/i),
  ]);
  const spf = await checkSpf(dns, domain);
  return {
    host, domain, checkedAt: new Date().toISOString(),
    mx, spf, dmarc, dkim, mtaSts, tlsRpt, bimi,
    smtpTested: false,
    queries: dns.used(),
    ms: Date.now() - started,
  };
}
