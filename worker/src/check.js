import { parseCertificate, hostMatches, fingerprints, publicCert, bytesEqual } from './x509.js';
import { probeTls, TlsProbeError } from './tls.js';
import { isCloudflareIp } from './cfips.js';
import { registrableDomain, lookupDomain, checkDelegation, dnssecBroken } from './domain.js';
import { parseOcspResponse, queryOcsp, queryCrl, safeFetchUrl, readCapped, certIdHashes } from './ocsp.js';

const UA = 'Mozilla/5.0 (compatible; SSLChecker/1.0; +https://github30.github.io/opus55-ssl-checker/)';
const DOH = ['https://cloudflare-dns.com/dns-query', 'https://dns.google/resolve'];
const DNS_STATUS = { 0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 5: 'REFUSED' };

async function doh(name, type) {
  let lastErr;
  for (const base of DOH) {
    try {
      const r = await fetch(`${base}?name=${encodeURIComponent(name)}&type=${type}`, {
        headers: { accept: 'application/dns-json' },
        signal: AbortSignal.timeout(4000),
      });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return await r.json();
    } catch (e) { lastErr = e; }
  }
  throw lastErr;
}

export async function resolveDns(host) {
  const t0 = Date.now();
  try {
    const [a, aaaa] = await Promise.all([doh(host, 'A'), doh(host, 'AAAA')]);
    const pick = (r, type) => (r.Answer || []).filter((x) => x.type === type).map((x) => x.data);
    const cname = [...new Set([...pick(a, 5), ...pick(aaaa, 5)])].map((s) => s.replace(/\.$/, ''));
    const status = DNS_STATUS[a.Status] || String(a.Status);
    const out = { status, a: pick(a, 1), aaaa: pick(aaaa, 28), cname, ad: !!a.AD, ms: Date.now() - t0 };
    out.ok = a.Status === 0 && (out.a.length > 0 || out.aaaa.length > 0);
    return out;
  } catch (e) {
    return { ok: false, status: 'ERROR', error: String(e.message || e), a: [], aaaa: [], cname: [], ms: Date.now() - t0 };
  }
}

/** Fetch with the Workers runtime's own certificate verification = "would a strict client trust this?" */
export async function httpsProbe(host, port, timeoutMs = 8000) {
  const t0 = Date.now();
  const url = `https://${host}${port === 443 ? '' : `:${port}`}/`;
  try {
    const r = await fetch(url, { redirect: 'manual', headers: { 'user-agent': UA }, signal: AbortSignal.timeout(timeoutMs) });
    r.body?.cancel().catch(() => {});
    const server = r.headers.get('server');
    const out = {
      ok: true,
      status: r.status,
      location: r.headers.get('location'),
      hsts: r.headers.get('strict-transport-security'),
      server,
      ms: Date.now() - t0,
    };
    // Cloudflare reports origin TLS failures as 525/526 and edge/origin errors as 520–530.
    if (r.status === 526) { out.ok = false; out.error = 'invalid_certificate'; }
    else if (r.status === 525) { out.ok = false; out.error = 'ssl_handshake_failed'; }
    else if (r.status >= 520 && r.status <= 530 && /cloudflare/i.test(server || '')) { out.ok = false; out.error = `cloudflare_${r.status}`; }
    return out;
  } catch (e) {
    // Certificate problems come back as 525/526 responses, so a thrown error here is network-level.
    const timeout = e && (e.name === 'TimeoutError' || e.name === 'AbortError');
    return { ok: false, error: timeout ? 'timeout' : 'request_failed', ms: Date.now() - t0 };
  }
}

/** Network-level failures (long-haul paths from distant Cloudflare colos) are retried once. */
async function httpsProbeWithRetry(host, port) {
  const first = await httpsProbe(host, port, 8000);
  if (first.ok !== false || !['timeout', 'request_failed'].includes(first.error)) return { ...first, attempts: 1 };
  const second = await httpsProbe(host, port, 12000);
  return { ...second, attempts: 2, firstError: first.error };
}

// Revocation / AIA hosts of public CAs. Used only when the HTTPS probe failed for network reasons,
// so we can still check revocation without letting arbitrary certificates choose what we fetch.
const CA_HOSTS = /(^|\.)(lencr\.org|letsencrypt\.org|digicert\.com|digicert\.cn|sectigo\.com|comodoca\.com|usertrust\.com|globalsign\.(com|net)|godaddy\.com|starfieldtech\.com|amazontrust\.com|pki\.goog|entrust\.net|identrust\.com|ssl\.com|certum\.pl|buypass\.(com|no)|harica\.gr|microsoft\.com|apple\.com|quovadisglobal\.com|cybertrust\.ne\.jp|secomtrust\.net|jprs\.jp|actalis\.it|telesec\.de|swisssign\.net|trustwave\.com|geotrust\.com|thawte\.com|rapidssl\.com|zerossl\.com|e-tugra\.com|wosign\.com|certigna\.fr)$/i;
export const isCaUrl = (u) => { try { return CA_HOSTS.test(new URL(u).hostname); } catch { return false; } };

export async function httpProbe(host) {
  try {
    const r = await fetch(`http://${host}/`, { redirect: 'manual', headers: { 'user-agent': UA }, signal: AbortSignal.timeout(6000) });
    r.body?.cancel().catch(() => {});
    const loc = r.headers.get('location') || '';
    return { ok: true, status: r.status, redirectsToHttps: r.status >= 300 && r.status < 400 && /^https:/i.test(loc) };
  } catch {
    return { ok: false };
  }
}

async function fetchCaIssuer(url) {
  const safe = safeFetchUrl(url);
  if (!safe) return null;
  try {
    const r = await fetch(safe, { redirect: 'manual', signal: AbortSignal.timeout(5000) });
    if (!r.ok) { r.body?.cancel().catch(() => {}); return null; }
    return parseCertificate(await readCapped(r, 64 * 1024));
  } catch { return null; }
}

const firstHttp = (urls) => urls.find((u) => /^https?:\/\//i.test(u));



const sanMatches = (names, host) => names.some((n) => {
  n = String(n).toLowerCase();
  return n === host || (n.startsWith('*.') && host.endsWith(n.slice(1)) && host.split('.').length === n.split('.').length);
});

/** Certificate Transparency fallback when we cannot open a raw TCP socket (e.g. hosts behind Cloudflare). */
export async function ctLookup(host) {
  const direct = await ctLookupOne(host, host);
  if (direct) return direct;
  const parent = host.split('.').slice(1).join('.');
  return parent.includes('.') ? ctLookupOne(host, parent) : null; // wildcard certs are logged under the parent name
}

async function ctLookupOne(host, query) {
  // Cert Spotter: fast, lists unexpired issuances.
  try {
    const r = await fetch(`https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(query)}&expand=dns_names&expand=issuer`, {
      headers: { 'user-agent': UA }, signal: AbortSignal.timeout(5000),
    });
    if (r.ok) {
      const now = Date.now();
      const rows = (await r.json())
        .filter((x) => !x.revoked && sanMatches(x.dns_names || [], host) && Date.parse(x.not_before) <= now && Date.parse(x.not_after) > now)
        .sort((a, b) => Date.parse(b.not_before) - Date.parse(a.not_before));
      if (rows.length) {
        const x = rows[0];
        const iss = x.issuer || {};
        const issuerCN = /CN=([^,]+)/.exec(iss.name || '')?.[1] || iss.friendly_name;
        return {
          subject: { CN: x.dns_names[0] },
          issuer: { CN: issuerCN, ...(iss.friendly_name ? { O: iss.friendly_name } : {}) },
          subjectString: `CN=${x.dns_names[0]}`,
          issuerString: iss.name || iss.friendly_name || '',
          notBefore: new Date(x.not_before).toISOString(),
          notAfter: new Date(x.not_after).toISOString(),
          sans: x.dns_names,
          sha256: x.cert_sha256 ? x.cert_sha256.toUpperCase() : undefined,
          ctCandidates: rows.length,
          fromCT: 'certspotter',
        };
      }
    }
  } catch { /* fall through */ }
  try {
    const r = await fetch(`https://crt.sh/?q=${encodeURIComponent(query)}&output=json&exclude=expired&deduplicate=Y`, {
      headers: { 'user-agent': UA }, signal: AbortSignal.timeout(6000),
    });
    if (!r.ok) return null;
    const now = Date.now();
    const rows = (await r.json())
      .filter((x) => sanMatches(String(x.name_value || '').split('\n'), host) && Date.parse(`${x.not_before}Z`) <= now)
      .sort((a, b) => Date.parse(b.not_before) - Date.parse(a.not_before));
    if (!rows.length) return null;
    const x = rows[0];
    const issuerCN = /CN=([^,]+)/.exec(x.issuer_name || '')?.[1] || x.issuer_name;
    const issuerO = /O=("[^"]+"|[^,]+)/.exec(x.issuer_name || '')?.[1]?.replace(/"/g, '');
    return {
      subject: { CN: x.common_name },
      issuer: { CN: issuerCN, ...(issuerO ? { O: issuerO } : {}) },
      subjectString: `CN=${x.common_name}`,
      issuerString: x.issuer_name,
      serial: String(x.serial_number || '').toUpperCase(),
      notBefore: new Date(`${x.not_before}Z`).toISOString(),
      notAfter: new Date(`${x.not_after}Z`).toISOString(),
      sans: String(x.name_value || '').split('\n'),
      ctCandidates: rows.length,
      fromCT: 'crt.sh',
    };
  } catch { return null; }
}

const TRANSIENT = new Set(['timeout', 'closed', 'connect', 'error']);

/** Raw TLS probe with one retry: long-haul connections from distant Cloudflare colos occasionally time out or drop. */
async function probeWithRetry(connect, host, port, isIp) {
  let last;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const r = await probeTls(connect, host, port, { sni: isIp ? null : host, timeoutMs: attempt ? 10000 : 8000 });
      return { ok: true, attempts: attempt + 1, ...r };
    } catch (e) {
      last = e instanceof TlsProbeError ? { ok: false, code: e.code, error: e.message } : { ok: false, code: 'error', error: 'TLS probe failed' };
      if (!TRANSIENT.has(last.code)) break;
    }
  }
  return last;
}

export async function checkHost({ host, port, isIp }, { connect }) {
  const started = Date.now();
  const result = { host, port, checkedAt: new Date().toISOString() };

  // Registration (RDAP/WHOIS) + delegation health run alongside everything else.
  const domainTask = isIp ? Promise.resolve([null, null]) : (async () => {
    const reg = registrableDomain(host);
    const info = await lookupDomain(connect, reg);
    const deleg = info.registered === false ? null : await checkDelegation(connect, reg, info.nameservers || []);
    return [info, deleg];
  })().catch(() => [null, null]);

  result.dns = isIp ? { ok: true, status: 'IP', a: [host], aaaa: [], cname: [] } : await resolveDns(host);
  if (!result.dns.ok) {
    if (result.dns.status === 'SERVFAIL') result.dns.dnssecBroken = await dnssecBroken(host);
    [result.domain, result.delegation] = await domainTask;
    result.ms = Date.now() - started;
    return result;
  }

  const [probe, https, http] = await Promise.all([
    probeWithRetry(connect, host, port, isIp),
    isIp ? Promise.resolve({ ok: null, skipped: true }) : httpsProbeWithRetry(host, port),
    port === 443 && !isIp ? httpProbe(host) : Promise.resolve(null),
  ]);
  result.https = https;
  result.http = http;

  if (!probe.ok) {
    const ips = [...(result.dns.a || []), ...(result.dns.aaaa || [])];
    const cfProxied = probe.code === 'cf_blocked' && ips.some(isCloudflareIp);
    if (probe.code === 'cf_blocked' && !cfProxied) { probe.code = 'blocked'; probe.error = 'This address cannot be checked'; }
    result.tls = { ok: false, code: probe.code, error: probe.error, cfProxied, tls13Only: probe.code === 'alert_protocol_version' };
    // Hosts behind Cloudflare (no raw sockets) or TLS 1.3-only servers that a strict client trusts:
    // fall back to Certificate Transparency so the user still gets dates.
    if (!isIp && https.ok === true && probe.code !== 'refused' && probe.code !== 'blocked') {
      const ct = await ctLookup(host);
      if (ct) {
        result.tls.fallback = 'ct';
        ct.hostMatch = hostMatches({ sans: ct.sans, ipSans: [] }, host);
        result.chain = [ct];
      }
    }
    [result.domain, result.delegation] = await domainTask;
    result.ms = Date.now() - started;
    return result;
  }

  result.tls = { ok: true, attempts: probe.attempts, version: probe.version, cipher: probe.cipher, secureRenegotiation: probe.secureRenegotiation, sct: probe.sct };

  const parsed = probe.certs.slice(0, 10).map((der) => { try { return parseCertificate(der); } catch { return null; } });
  if (!parsed.length || !parsed[0]) {
    result.tls.ok = false;
    result.tls.code = parsed.length ? 'bad_certificate' : 'no_certificate';
    result.tls.error = parsed.length ? 'Could not parse the server certificate' : 'Server sent no certificate';
    [result.domain, result.delegation] = await domainTask;
    result.ms = Date.now() - started;
    return result;
  }
  const parseErrors = parsed.filter((c) => !c).length;
  const chain = parsed.filter(Boolean);
  const leaf = chain[0];

  // Chain linkage: each cert should be issued by the next one.
  let ordered = parseErrors === 0;
  for (let i = 0; i + 1 < chain.length; i++) if (!bytesEqual(chain[i]._issuerDer, chain[i + 1]._subjectDer)) ordered = false;

  // Only contact URLs embedded in the certificate when a strict TLS client already trusts it, so a
  // forged certificate cannot turn this API into a request proxy.
  const selfSigned = leaf.selfIssued && chain.length === 1;
  const transient = https.ok === false && ['timeout', 'request_failed'].includes(https.error);
  const trusted = https.ok === true;
  const mayFetch = (u) => !!u && (trusted || (transient && !selfSigned && isCaUrl(u)));

  // Complete = the leaf's issuer was served (the most common real-world misconfiguration is a missing intermediate).
  let issuer = chain.slice(1).find((c) => bytesEqual(leaf._issuerDer, c._subjectDer)) || null;
  let complete = selfSigned ? null : !!issuer;
  let missingIssuer = null;
  if (!issuer && !selfSigned) {
    const url = firstHttp(leaf.caIssuers);
    const fetched = mayFetch(url) ? await fetchCaIssuer(url) : null;
    if (fetched && bytesEqual(fetched._subjectDer, leaf._issuerDer)) {
      issuer = fetched;
      if (fetched.selfIssued) complete = true; // leaf issued directly by a root
      else missingIssuer = { subject: fetched.subjectString };
    }
  }

  // Revocation: staple → OCSP → CRL
  const revocation = { staple: null, ocsp: null, crl: null };
  const hashes = issuer ? await certIdHashes(leaf, issuer) : null;
  if (probe.staple) {
    try { revocation.staple = parseOcspResponse(probe.staple, leaf, hashes); } catch { revocation.staple = { status: 'error', detail: 'unparseable staple' }; }
  }
  {
    const ocspUrl = firstHttp(leaf.ocsp);
    if (mayFetch(ocspUrl) && issuer) {
      try { revocation.ocsp = await queryOcsp(ocspUrl, leaf, issuer); } catch { revocation.ocsp = { status: 'error', detail: 'responder unavailable' }; }
    }
    const crlUrl = firstHttp(leaf.crl);
    if ((!revocation.ocsp || revocation.ocsp.status === 'error') && mayFetch(crlUrl)) {
      try { revocation.crl = await queryCrl(crlUrl, leaf); } catch { revocation.crl = { status: 'error', detail: 'CRL unavailable' }; }
    }
  }
  result.revocation = revocation;

  const out = [];
  for (const c of chain) out.push({ ...publicCert(c), ...(await fingerprints(c)) });
  out[0].hostMatch = hostMatches(leaf, host);
  result.chain = out;
  result.chainInfo = {
    ordered,
    complete,
    count: chain.length,
    parseErrors,
    sentRoot: chain.length > 1 && chain[chain.length - 1].selfIssued,
    missingIssuer,
  };
  [result.domain, result.delegation] = await domainTask;
  result.ms = Date.now() - started;
  return result;
}
