import { parseCertificate, hostMatches, fingerprints, publicCert, bytesEqual } from './x509.js';
import { probeTls, TlsProbeError } from './tls.js';
import { parseOcspResponse, queryOcsp, queryCrl } from './ocsp.js';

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
    const out = { status, a: pick(a, 1), aaaa: pick(aaaa, 28), cname, ms: Date.now() - t0 };
    out.ok = a.Status === 0 && (out.a.length > 0 || out.aaaa.length > 0);
    return out;
  } catch (e) {
    return { ok: false, status: 'ERROR', error: String(e.message || e), a: [], aaaa: [], cname: [], ms: Date.now() - t0 };
  }
}

/** Fetch with the Workers runtime's own certificate verification = "would a strict client trust this?" */
export async function httpsProbe(host, port) {
  const t0 = Date.now();
  const url = `https://${host}${port === 443 ? '' : `:${port}`}/`;
  try {
    const r = await fetch(url, { redirect: 'manual', headers: { 'user-agent': UA }, signal: AbortSignal.timeout(8000) });
    r.body?.cancel();
    const out = {
      ok: true,
      status: r.status,
      location: r.headers.get('location'),
      hsts: r.headers.get('strict-transport-security'),
      server: r.headers.get('server'),
      ms: Date.now() - t0,
    };
    // Cloudflare surfaces origin TLS failures as 525/526.
    if (r.status === 525 || r.status === 526) { out.ok = false; out.error = r.status === 526 ? 'invalid_certificate' : 'ssl_handshake_failed'; }
    return out;
  } catch (e) {
    return { ok: false, error: String(e.message || e).slice(0, 300), ms: Date.now() - t0 };
  }
}

export async function httpProbe(host) {
  try {
    const r = await fetch(`http://${host}/`, { redirect: 'manual', headers: { 'user-agent': UA }, signal: AbortSignal.timeout(6000) });
    r.body?.cancel();
    const loc = r.headers.get('location') || '';
    return { ok: true, status: r.status, location: loc || null, redirectsToHttps: r.status >= 300 && r.status < 400 && /^https:/i.test(loc) };
  } catch (e) {
    return { ok: false, error: String(e.message || e).slice(0, 200) };
  }
}

async function fetchCaIssuer(url) {
  if (!/^https?:\/\//i.test(url)) return null;
  try {
    const r = await fetch(url, { signal: AbortSignal.timeout(5000) });
    if (!r.ok) return null;
    const b = new Uint8Array(await r.arrayBuffer());
    if (b.length > 64 * 1024) return null;
    return parseCertificate(b);
  } catch { return null; }
}

const sanMatches = (names, host) => names.some((n) => {
  n = String(n).toLowerCase();
  return n === host || (n.startsWith('*.') && host.endsWith(n.slice(1)) && host.split('.').length === n.split('.').length);
});

/** Certificate Transparency fallback when we cannot open a raw TCP socket (e.g. hosts behind Cloudflare). */
export async function ctLookup(host) {
  // Cert Spotter: fast, lists unexpired issuances.
  try {
    const r = await fetch(`https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(host)}&expand=dns_names&expand=issuer`, {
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
    const r = await fetch(`https://crt.sh/?q=${encodeURIComponent(host)}&output=json&exclude=expired&deduplicate=Y`, {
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

export async function checkHost({ host, port, isIp }, { connect }) {
  const started = Date.now();
  const result = { host, port, checkedAt: new Date().toISOString() };

  result.dns = isIp ? { ok: true, status: 'IP', a: [host], aaaa: [], cname: [] } : await resolveDns(host);
  if (!result.dns.ok) {
    result.ms = Date.now() - started;
    return result;
  }

  const [probe, https, http] = await Promise.all([
    probeTls(connect, host, port, { sni: isIp ? null : host }).then((r) => ({ ok: true, ...r }), (e) => ({
      ok: false, code: e instanceof TlsProbeError ? e.code : 'error', error: String(e.message || e).slice(0, 300),
    })),
    isIp ? Promise.resolve({ ok: null, skipped: true }) : httpsProbe(host, port),
    port === 443 && !isIp ? httpProbe(host) : Promise.resolve(null),
  ]);
  result.https = https;
  result.http = http;

  if (!probe.ok) {
    result.tls = { ok: false, code: probe.code, error: probe.error, cfProxied: probe.code === 'cf_blocked' };
    // TLS 1.3-only servers or hosts behind Cloudflare we cannot reach with raw sockets:
    // fall back to Certificate Transparency so the user still gets dates.
    if (!isIp && (probe.code === 'cf_blocked' || probe.code === 'alert_protocol_version' || probe.code === 'alert_handshake_failure' || (https.ok && probe.code !== 'refused'))) {
      const ct = await ctLookup(host);
      if (ct) {
        result.tls.fallback = 'ct';
        ct.hostMatch = hostMatches({ sans: ct.sans, ipSans: [] }, host);
        result.chain = [ct];
      }
    }
    result.ms = Date.now() - started;
    return result;
  }

  result.tls = { ok: true, version: probe.version, cipher: probe.cipher, secureRenegotiation: probe.secureRenegotiation, sct: probe.sct };

  const parsed = [];
  for (const der of probe.certs.slice(0, 10)) {
    try { parsed.push(parseCertificate(der)); } catch (e) { parsed.push(null); }
  }
  if (!parsed.length || !parsed[0]) {
    result.tls.ok = false;
    result.tls.code = 'bad_certificate';
    result.tls.error = 'Could not parse the server certificate';
    result.ms = Date.now() - started;
    return result;
  }
  const chain = parsed.filter(Boolean);
  const leaf = chain[0];

  // Chain linkage: each cert should be issued by the next one.
  let ordered = true;
  for (let i = 0; i + 1 < chain.length; i++) if (!bytesEqual(chain[i]._issuerDer, chain[i + 1]._subjectDer)) ordered = false;

  // Is the chain complete? The last cert should either be a root, or be issued by a root (which servers may omit).
  const last = chain[chain.length - 1];
  let complete = null;
  let fetchedIssuer = null;
  if (last.selfIssued) complete = true;
  else if (last.caIssuers.length) {
    fetchedIssuer = await fetchCaIssuer(last.caIssuers[0]);
    if (fetchedIssuer) complete = chain.length > 1 ? fetchedIssuer.selfIssued : false;
  }
  const issuer = chain[1] && bytesEqual(leaf._issuerDer, chain[1]._subjectDer) ? chain[1]
    : (fetchedIssuer && bytesEqual(leaf._issuerDer, fetchedIssuer._subjectDer) ? fetchedIssuer : null);

  // Revocation: staple → OCSP → CRL
  const revocation = { staple: null, ocsp: null, crl: null };
  if (probe.staple) {
    try { revocation.staple = parseOcspResponse(probe.staple, leaf); } catch (e) { revocation.staple = { status: 'error', detail: 'unparseable staple' }; }
  }
  if (leaf.ocsp.length && issuer) {
    try { revocation.ocsp = await queryOcsp(leaf.ocsp[0], leaf, issuer); } catch (e) { revocation.ocsp = { status: 'error', detail: String(e.message || e).slice(0, 120) }; }
  }
  if (!revocation.ocsp && leaf.crl.length) {
    try { revocation.crl = await queryCrl(leaf.crl[0], leaf); } catch (e) { revocation.crl = { status: 'error', detail: String(e.message || e).slice(0, 120) }; }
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
    sentRoot: chain.length > 1 && last.selfIssued,
    missingIssuer: complete === false && fetchedIssuer ? { subject: fetchedIssuer.subjectString } : null,
  };
  result.ms = Date.now() - started;
  return result;
}
