// Domain registration (RDAP, falling back to WHOIS over TCP/43) and delegation health checks.
import { dnsTcpQuery } from './dnstcp.js';
import { readCapped } from './ocsp.js';
import { isCloudflareIp } from './cfips.js';

const UA = 'Mozilla/5.0 (compatible; SSLChecker/1.0; +https://github30.github.io/opus55-ssl-checker/)';

// Second-level labels under ccTLDs that act as public suffixes (co.jp, com.vn, co.uk, ...).
const SLD = new Set(['co', 'ne', 'or', 'ac', 'go', 'ed', 'gr', 'lg', 'ad', 'com', 'net', 'org', 'edu', 'gov', 'mil', 'ltd', 'plc', 'sch', 'nic', 'info', 'biz', 'gen', 'firm', 'ind', 'int', 'nom', 'me', 'pe', 're', 'hs', 'ms', 'es', 'kg', 'sc', 'id', 'web', 'gob', 'or']);

/** Best-effort registrable domain ("www.shop.example.co.jp" → "example.co.jp"). */
export function registrableDomain(host) {
  const l = host.toLowerCase().replace(/\.$/, '').split('.');
  if (l.length <= 2) return l.join('.');
  const tld = l[l.length - 1];
  const sld = l[l.length - 2];
  const n = tld.length === 2 && SLD.has(sld) ? 3 : 2;
  return l.slice(-n).join('.');
}

// ---------- RDAP ----------
let bootstrap = null;
let bootstrapAt = 0;
async function rdapBase(tld) {
  if (!bootstrap || Date.now() - bootstrapAt > 86400000) {
    const r = await fetch('https://data.iana.org/rdap/dns.json', { cf: { cacheTtl: 86400, cacheEverything: true }, signal: AbortSignal.timeout(5000) });
    if (!r.ok) throw new Error('bootstrap unavailable');
    const j = await r.json();
    bootstrap = new Map();
    for (const [tlds, urls] of j.services) for (const t of tlds) bootstrap.set(t, urls.find((u) => u.startsWith('https://')) || urls[0]);
    bootstrapAt = Date.now();
  }
  return bootstrap.get(tld) || null;
}

const vcardName = (ent) => {
  const props = ent?.vcardArray?.[1] || [];
  const fn = props.find((p) => p[0] === 'fn');
  return fn ? String(fn[3]) : null;
};

export function parseRdap(j) {
  const ev = (a) => j.events?.find((e) => e.eventAction === a)?.eventDate || null;
  const registrar = (j.entities || []).find((e) => (e.roles || []).includes('registrar'));
  return {
    registered: true,
    registrar: vcardName(registrar) || registrar?.publicIds?.[0]?.identifier || null,
    created: ev('registration'),
    expires: ev('expiration'),
    updated: ev('last changed'),
    statuses: (j.status || []).map(normStatus),
    nameservers: (j.nameservers || []).map((n) => String(n.ldhName || '').toLowerCase().replace(/\.$/, '')).filter(Boolean),
    dnssec: j.secureDNS ? !!j.secureDNS.delegationSigned : null,
  };
}

async function rdapLookup(domain) {
  const base = await rdapBase(domain.split('.').pop());
  if (!base) return null;
  const r = await fetch(`${base.replace(/\/?$/, '/')}domain/${domain}`, {
    headers: { accept: 'application/rdap+json, application/json', 'user-agent': UA },
    signal: AbortSignal.timeout(6000),
  });
  if (r.status === 404) { r.body?.cancel().catch(() => {}); return { source: 'rdap', registered: false }; }
  if (!r.ok) { r.body?.cancel().catch(() => {}); throw new Error(`RDAP HTTP ${r.status}`); }
  const j = JSON.parse(new TextDecoder().decode(await readCapped(r, 256 * 1024)));
  return { source: 'rdap', ...parseRdap(j) };
}

// ---------- WHOIS (TCP 43) ----------
const whoisServers = new Map([['jp', 'whois.jprs.jp']]);

async function whoisRaw(connect, server, query, timeoutMs = 6000) {
  let socket;
  let tid;
  const timer = new Promise((_, rej) => { tid = setTimeout(() => rej(new Error('whois timeout')), timeoutMs); });
  const run = async () => {
    socket = connect({ hostname: server, port: 43 });
    socket.closed.catch(() => {});
    const w = socket.writable.getWriter();
    await w.write(new TextEncoder().encode(`${query}\r\n`));
    w.releaseLock();
    const reader = socket.readable.getReader();
    const parts = [];
    let total = 0;
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > 128 * 1024) break;
      parts.push(value);
    }
    const buf = new Uint8Array(total > 128 * 1024 ? 128 * 1024 : total);
    let p = 0;
    for (const x of parts) { const n = Math.min(x.length, buf.length - p); buf.set(x.subarray(0, n), p); p += n; if (p >= buf.length) break; }
    return new TextDecoder('utf-8', { fatal: false }).decode(buf);
  };
  try { return await Promise.race([run(), timer]); } finally {
    clearTimeout(tid);
    try { socket && socket.close().catch(() => {}); } catch { /* ignore */ }
  }
}

async function whoisServerFor(connect, tld) {
  if (whoisServers.has(tld)) return whoisServers.get(tld);
  const txt = await whoisRaw(connect, 'whois.iana.org', tld);
  const m = /^(?:refer|whois):\s*(\S+)/im.exec(txt);
  const server = m ? m[1].toLowerCase() : null;
  if (server && /^[a-z0-9.-]+$/.test(server)) whoisServers.set(tld, server);
  return server;
}

function parseDate(s) {
  if (!s) return null;
  const m = /(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})(?:[T\s]+(\d{1,2}):(\d{2})(?::(\d{2}))?)?/.exec(s);
  if (!m) return null;
  return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0))).toISOString();
}

export function normStatus(s) {
  return String(s).trim().split(/\s+https?:/)[0].replace(/[\s_-]+(\w)/g, (_, c) => c.toUpperCase()).replace(/^\w/, (c) => c.toLowerCase());
}

/** Parse free-form WHOIS text (generic gTLD/ccTLD formats + JPRS). */
export function parseWhois(txt) {
  const notFound = /^\s*(?:%\s*)?(?:no match|not found|no data found|no entries found|domain not found|nothing found|no object found|the queried object does not exist|domain .* is not registered|status:\s*(?:free|available)|no matching record)/im;
  if (notFound.test(txt) && !/^\s*(?:registry expiry date|creation date|\[domain name\]|domain name:)/im.test(txt.replace(/^.*(?:no match|not found).*$/gim, ''))) {
    return { registered: false };
  }
  const line = (re) => { const m = re.exec(txt); return m ? m[1].trim() : null; };
  const all = (re) => [...txt.matchAll(re)].map((m) => m[1].trim());
  const out = { registered: true };
  out.registrar = line(/^\s*(?:(?:sponsoring )?registrar(?: name)?\s*:|(?:[a-z]\.\s*)?\[registrar\])\s*(.+)$/im);
  out.expires = parseDate(line(/^\s*(?:registry expiry date|registrar registration expiration date|expiration date|expiry date|expiration time|expire date|expires on|expires|paid-till|renewal date|(?:[a-z]\.\s*)?\[expires on\]|\[有効期限\])\s*:?\s*(.+)$/im))
    || parseDate(line(/^\s*(?:[a-z]\.\s*)?\[state\]\s+\S+\s*\(([^)]+)\)/im));
  out.created = parseDate(line(/^\s*(?:creation date|created|registered on|registration time|(?:[a-z]\.\s*)?\[registered date\]|\[created on\])\s*:?\s*(.+)$/im));
  out.updated = parseDate(line(/^\s*(?:updated date|last updated|last-update|changed|(?:[a-z]\.\s*)?\[last update(?:d)?\])\s*:?\s*(.+)$/im));
  const st = [
    ...all(/^\s*(?:domain status|status|state)\s*:\s*(.+)$/gim),
    ...all(/^\s*(?:[a-z]\.\s*)?\[(?:status|state)\]\s+(.+)$/gim),
  ].flatMap((s) => s.split(/,\s*/)).map((s) => s.replace(/\s*\(.*\)$/, '')).filter(Boolean);
  out.statuses = [...new Set(st.map(normStatus))].slice(0, 12);
  out.nameservers = [...new Set(all(/^\s*(?:name server|nameserver|nserver|nameservers|(?:[a-z]\.\s*)?\[name server\]|\[ネームサーバ\])\s*:?\s*([a-z0-9.-]+\.[a-z0-9-]+)\.?\s*/gim).map((s) => s.toLowerCase()))].slice(0, 13);
  const ds = line(/^\s*(?:dnssec|(?:[a-z]\.\s*)?\[signing key\])\s*:?\s*(.*)$/im);
  out.dnssec = ds == null ? null : /signed|yes|true|delegation/i.test(ds) && !/unsigned/i.test(ds);
  return out;
}

async function whoisLookup(connect, domain) {
  const tld = domain.split('.').pop();
  const server = await whoisServerFor(connect, tld);
  if (!server) return null;
  const q = server === 'whois.jprs.jp' ? `${domain}/e` : (server === 'whois.denic.de' ? `-T dn,ace ${domain}` : domain);
  const txt = await whoisRaw(connect, server, q);
  return { source: 'whois', server, ...parseWhois(txt) };
}

export async function lookupDomain(connect, domain) {
  try {
    const r = await rdapLookup(domain);
    if (r) return { domain, ...r };
  } catch { /* fall back to WHOIS */ }
  try {
    const w = await whoisLookup(connect, domain);
    if (w) return { domain, ...w };
    return { domain, registered: null, error: 'no RDAP/WHOIS server for this TLD' };
  } catch (e) {
    return { domain, registered: null, error: /cloudflare|proxy request/i.test(String(e.message)) ? 'whois blocked' : 'lookup failed' };
  }
}

// ---------- Delegation ----------
function isPrivateIp(ip) {
  if (ip.includes(':')) return /^(::1?$|f[cd]|fe[89ab])/i.test(ip);
  const [a, b] = ip.split('.').map(Number);
  return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

async function doh(name, type, extra = '') {
  const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}${extra}`, {
    headers: { accept: 'application/dns-json' }, signal: AbortSignal.timeout(4000),
  });
  if (!r.ok) throw new Error(`DoH ${r.status}`);
  return r.json();
}

/**
 * Check each nameserver of the registrable domain: resolvable, reachable over TCP/53, answers
 * authoritatively (AA) for the zone's SOA, and consistent SOA serials.
 */
export async function checkDelegation(connect, domain, registryNs = []) {
  let dnsNs = [];
  let nsStatus = null;
  try {
    const j = await doh(domain, 'NS');
    nsStatus = j.Status;
    dnsNs = (j.Answer || []).filter((a) => a.type === 2).map((a) => a.data.toLowerCase().replace(/\.$/, ''));
  } catch { /* ignore */ }
  const names = [...new Set((registryNs.length ? registryNs : dnsNs))].slice(0, 6);
  const servers = await Promise.all(names.map(async (name) => {
    const s = { name, ips: [] };
    try {
      const [a, aaaa] = await Promise.all([doh(name, 'A'), doh(name, 'AAAA')]);
      s.ips = [...(a.Answer || []).filter((x) => x.type === 1), ...(aaaa.Answer || []).filter((x) => x.type === 28)].map((x) => x.data).slice(0, 4);
    } catch { /* ignore */ }
    if (!s.ips.length) { s.status = 'unresolvable'; return s; }
    const ip = s.ips.find((x) => !x.includes(':')) || s.ips[0];
    if (isPrivateIp(ip)) { s.status = 'private'; return s; }
    if (isCloudflareIp(ip)) { s.status = 'skipped'; return s; } // Workers cannot open raw sockets to Cloudflare IPs
    try {
      const r = await dnsTcpQuery(connect, ip, domain, 6, 4000);
      s.rcode = r.rcode;
      s.aa = r.aa;
      s.serial = r.serial;
      s.status = r.rcode === 'NOERROR' && r.aa && r.serial != null ? 'ok' : (r.rcode === 'REFUSED' || !r.aa ? 'lame' : 'error');
    } catch (e) {
      s.status = /cloudflare|proxy request/i.test(String(e.message)) ? 'skipped' : 'timeout';
    }
    return s;
  }));
  const reg = new Set(registryNs);
  const dns = new Set(dnsNs);
  // Mismatch = the registry delegates to a server the zone itself does not list (WHOIS often shows only a subset, so a subset is fine).
  const missingInZone = registryNs.filter((n) => !dns.has(n));
  const nsMatch = registryNs.length && dnsNs.length ? missingInZone.length === 0 : null;
  const serials = [...new Set(servers.filter((s) => s.serial != null).map((s) => s.serial))];
  return { domain, registryNs: [...reg], dnsNs, nsStatus, nsMatch, missingInZone, servers, serials };
}

/** When the resolver says SERVFAIL, retry with checking disabled: success ⇒ DNSSEC validation failure. */
export async function dnssecBroken(host) {
  try {
    const r = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A&cd=true`, {
      headers: { accept: 'application/dns-json' }, signal: AbortSignal.timeout(4000),
    });
    if (!r.ok) return null;
    const j = await r.json();
    return j.Status === 0 || j.Status === 3;
  } catch { return null; }
}
