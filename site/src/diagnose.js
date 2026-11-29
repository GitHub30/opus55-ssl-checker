// Turn a raw API result into a human verdict: "will Chrome show this site, and if not, why?"
// Pure function (no DOM) so it can be unit-tested.

export const DAY = 86400000;
export const WARN_DAYS = 30;
export const CRIT_DAYS = 7;
const MAX_VALIDITY_DAYS = 398;

const RANK = { ok: 0, info: 0, warn: 1, error: 2 };

export function daysLeft(notAfter, now = Date.now()) {
  return Math.floor((Date.parse(notAfter) - now) / DAY);
}

/**
 * @param {object} r API result
 * @returns {{level:'ok'|'warn'|'error', days:number|null, chromeError:string|null, headline:string, checks:Array<{id:string, level:string, key:string, params?:object}>}}
 */
export function diagnose(r, now = Date.now()) {
  const checks = [];
  const add = (id, level, key, params) => checks.push({ id, level, key, params });
  let chromeError = null;
  let headline = null;
  let days = null;
  const fail = (code, key) => { if (!chromeError) { chromeError = code; headline = key; } };

  // --- DNS ---
  const dns = r.dns || {};
  if (!dns.ok) {
    if (dns.status === 'NXDOMAIN') add('dns', 'error', 'dns.nxdomain');
    else if (dns.status === 'SERVFAIL') add('dns', 'error', 'dns.servfail');
    else if (dns.status === 'NOERROR') add('dns', 'error', 'dns.norecord');
    else add('dns', 'error', 'dns.error', { detail: dns.error || dns.status });
    fail('ERR_NAME_NOT_RESOLVED', 'v.dns');
    return finish();
  }
  if (dns.status !== 'IP') add('dns', 'ok', 'dns.ok', { ips: [...(dns.a || []), ...(dns.aaaa || [])].slice(0, 4).join(', '), cname: (dns.cname || []).join(' → ') });

  const tls = r.tls || {};
  const https = r.https || {};
  const chain = r.chain || [];
  const leaf = chain[0];

  // --- Connection / handshake ---
  if (!tls.ok) {
    const c = tls.code || '';
    if (tls.cfProxied) add('tls', 'info', 'tls.cf');
    else if (c === 'refused') { add('tls', 'error', 'tls.refused', { port: r.port }); fail('ERR_CONNECTION_REFUSED', 'v.refused'); }
    else if (c === 'timeout') { add('tls', 'error', 'tls.timeout', { port: r.port }); fail('ERR_CONNECTION_TIMED_OUT', 'v.timeout'); }
    else if (c === 'not_tls') { add('tls', 'error', 'tls.nottls'); fail('ERR_SSL_PROTOCOL_ERROR', 'v.protocol'); }
    else if (https.ok) add('tls', 'info', 'tls.tls13only');
    else if (c.startsWith('alert_') || c === 'closed') { add('tls', 'error', 'tls.handshake', { detail: tls.error }); fail('ERR_SSL_PROTOCOL_ERROR', 'v.protocol'); }
    else { add('tls', 'error', 'tls.connect', { detail: tls.error }); fail('ERR_CONNECTION_FAILED', 'v.connect'); }
  } else if (tls.version && tls.version !== 'TLS 1.2') {
    add('tls', 'error', 'tls.oldversion', { version: tls.version });
    fail('ERR_SSL_VERSION_OR_CIPHER_MISMATCH', 'v.oldtls');
  } else {
    add('tls', 'ok', 'tls.ok', { version: tls.version, cipher: tls.cipher });
  }

  // --- Certificate ---
  if (leaf) {
    const est = !!leaf.fromCT;
    add('cert', 'ok', est ? 'cert.ct' : 'cert.ok', { cn: leaf.subject?.CN || '-', issuer: leaf.issuer?.CN || leaf.issuer?.O || '-' });

    // Revocation
    const rev = r.revocation || {};
    const st = [rev.staple, rev.ocsp, rev.crl].filter(Boolean);
    if (st.some((x) => x.status === 'revoked')) { add('rev', 'error', 'rev.revoked'); fail('NET::ERR_CERT_REVOKED', 'v.revoked'); }
    else if (st.some((x) => x.status === 'good')) add('rev', 'ok', 'rev.good', { src: [rev.staple?.status === 'good' && 'OCSP Staple', rev.ocsp?.status === 'good' && 'OCSP', rev.crl?.status === 'good' && 'CRL'].filter(Boolean).join(' / ') });
    else if (!est) add('rev', 'info', 'rev.unknown');

    // Expiry
    days = daysLeft(leaf.notAfter, now);
    const nb = Date.parse(leaf.notBefore);
    if (nb > now) { add('exp', 'error', 'exp.notyet', { date: leaf.notBefore }); fail('NET::ERR_CERT_DATE_INVALID', 'v.notyet'); }
    else if (days < 0) { add('exp', 'error', 'exp.expired', { date: leaf.notAfter, days: -days }); fail('NET::ERR_CERT_DATE_INVALID', 'v.expired'); }
    else if (days <= WARN_DAYS) add('exp', 'warn', 'exp.soon', { date: leaf.notAfter, days });
    else add('exp', 'ok', 'exp.ok', { date: leaf.notAfter, days });

    const lifetime = (Date.parse(leaf.notAfter) - nb) / DAY;
    if (!est && lifetime > MAX_VALIDITY_DAYS + 1 && nb > Date.UTC(2020, 8, 1) && !chain[0].selfIssued) {
      add('life', 'error', 'life.long', { days: Math.round(lifetime) });
      fail('NET::ERR_CERT_VALIDITY_TOO_LONG', 'v.toolong');
    }

    // Name
    if (leaf.hostMatch) add('name', 'ok', 'name.ok', { host: r.host });
    else { add('name', 'error', 'name.bad', { host: r.host, sans: (leaf.sans || []).slice(0, 6).join(', ') || leaf.subject?.CN || '-' }); fail('NET::ERR_CERT_COMMON_NAME_INVALID', 'v.name'); }

    if (!est) {
      // Key / signature strength
      if (/^(SHA1|MD5)/.test(leaf.sigAlg || '') || leaf.sigAlg === 'ECDSA-SHA1') { add('sig', 'error', 'sig.weak', { alg: leaf.sigAlg }); fail('NET::ERR_CERT_WEAK_SIGNATURE_ALGORITHM', 'v.weak'); }
      if (leaf.keyType === 'RSA' && leaf.keyBits < 2048) { add('key', 'error', 'key.weak', { bits: leaf.keyBits }); fail('NET::ERR_CERT_WEAK_KEY', 'v.weak'); }

      // Chain / trust
      const ci = r.chainInfo || {};
      const selfSigned = leaf.selfIssued && chain.length === 1;
      if (selfSigned) { add('chain', 'error', 'chain.self'); fail('NET::ERR_CERT_AUTHORITY_INVALID', 'v.untrusted'); }
      else if (https.ok === false && https.error === 'invalid_certificate' && !chromeError) { add('chain', 'error', 'chain.untrusted'); fail('NET::ERR_CERT_AUTHORITY_INVALID', 'v.untrusted'); }
      else if (ci.complete === false) add('chain', 'warn', 'chain.incomplete', { missing: ci.missingIssuer?.subject || '' });
      else if (ci.ordered === false) add('chain', 'warn', 'chain.order');
      else add('chain', 'ok', 'chain.ok', { n: ci.count });

      // Certificate Transparency (Chrome requires it for publicly-trusted certs)
      if (!selfSigned && !(leaf.sctCount > 0) && !tls.sct && !chromeError && https.ok) add('ct', 'warn', 'ct.none');
    }
  } else if (tls.ok === false && !chromeError && https.ok === false) {
    add('cert', 'error', 'cert.none');
    fail('ERR_SSL_PROTOCOL_ERROR', 'v.protocol');
  }

  // --- HTTP response ---
  if (https.ok && typeof https.status === 'number') {
    if (https.status >= 500) add('http', 'warn', 'http.5xx', { status: https.status });
    else if (https.status >= 300 && https.status < 400) add('http', 'ok', 'http.redirect', { status: https.status, location: https.location || '' });
    else if (https.status >= 400) add('http', 'info', 'http.4xx', { status: https.status });
    else add('http', 'ok', 'http.ok', { status: https.status, ms: https.ms });
  } else if (https.ok === false && https.error && https.error !== 'invalid_certificate' && tls.ok) {
    add('http', 'warn', 'http.fail', { detail: https.error });
  }
  if (r.http && r.http.ok && !r.http.redirectsToHttps && !chromeError) add('redir', 'info', 'redir.none');
  if (https.ok && !https.hsts && !chromeError && https.status < 400) add('hsts', 'info', 'hsts.none');

  return finish();

  function finish() {
    let level = 'ok';
    for (const c of checks) if (RANK[c.level] > RANK[level]) level = c.level;
    if (chromeError) level = 'error';
    if (!headline) {
      if (level === 'warn' && days !== null && days <= WARN_DAYS && days >= 0) headline = 'v.soon';
      else if (level === 'warn') headline = checks.find((c) => c.level === 'warn')?.id === 'chain' ? 'v.chain' : 'v.warn';
      else headline = 'v.ok';
    }
    return { level, days, chromeError, headline, checks };
  }
}
