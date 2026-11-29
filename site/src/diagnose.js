// Turn a raw API result into a human verdict: "will Chrome show this site, and if not, why?"
// Pure function (no DOM) so it can be unit-tested.

export const DAY = 86400000;
export const WARN_DAYS = 30;
export const CRIT_DAYS = 7;
const MAX_VALIDITY_DAYS = 398;

const RANK = { ok: 0, info: 0, warn: 1, error: 2 };

export function daysLeft(notAfter, now = Date.now()) {
  const t = Date.parse(notAfter);
  return Number.isFinite(t) ? Math.floor((t - now) / DAY) : null;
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
  let hardFail = false;
  const fail = (code, key) => { hardFail = true; if (!headline) { chromeError = code; headline = key; } };

  // --- DNS ---
  const dns = r.dns || {};
  let domainDays = null;
  if (!dns.ok) {
    domainChecks(true);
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
  const httpsWorks = https.ok === true;
  const untrusted = https.ok === false && https.error === 'invalid_certificate';

  // --- Connection / handshake ---
  if (!tls.ok) {
    const c = tls.code || '';
    if (tls.cfProxied) add('tls', 'info', 'tls.cf');
    else if (httpsWorks && tls.tls13Only) add('tls', 'info', 'tls.tls13only');
    else if (httpsWorks) add('tls', 'warn', 'tls.probefail', { code: c || '-' }); // raw probe failed, real HTTPS works
    else if (c === 'refused') { add('tls', 'error', 'tls.refused', { port: r.port }); fail('ERR_CONNECTION_REFUSED', 'v.refused'); }
    else if (c === 'timeout') { add('tls', 'error', 'tls.timeout', { port: r.port }); fail('ERR_CONNECTION_TIMED_OUT', 'v.timeout'); }
    else if (c === 'not_tls') { add('tls', 'error', 'tls.nottls'); fail('ERR_SSL_PROTOCOL_ERROR', 'v.protocol'); }
    else if (c === 'blocked') { add('tls', 'error', 'tls.blocked'); fail(null, 'v.blocked'); }
    else if (c.startsWith('alert_') || c === 'closed' || c === 'no_certificate' || c === 'bad_certificate') { add('tls', 'error', 'tls.handshake', { detail: tls.error }); fail('ERR_SSL_PROTOCOL_ERROR', 'v.protocol'); }
    else { add('tls', 'error', 'tls.connect', { detail: tls.error }); fail('ERR_CONNECTION_FAILED', 'v.connect'); }
  } else if (tls.version && tls.version !== 'TLS 1.2') {
    add('tls', 'error', 'tls.oldversion', { version: tls.version });
    fail('ERR_SSL_VERSION_OR_CIPHER_MISMATCH', 'v.oldtls');
  } else {
    add('tls', 'ok', 'tls.ok', { version: tls.version, cipher: tls.cipher });
  }

  // A strict client could not complete the handshake even though the server answered our probe
  // (e.g. only DHE / obsolete ciphers, which Chrome no longer offers).
  if (https.ok === false && https.error === 'ssl_handshake_failed') {
    add('https', 'error', 'https.handshake', { cipher: tls.cipher || '-' });
    fail('ERR_SSL_VERSION_OR_CIPHER_MISMATCH', 'v.cipher');
  }

  // --- Certificate ---
  if (leaf) {
    const est = !!leaf.fromCT;
    add('cert', 'ok', est ? 'cert.ct' : 'cert.ok', { cn: leaf.subject?.CN || '-', issuer: leaf.issuer?.CN || leaf.issuer?.O || '-' });

    // Expiry
    days = daysLeft(leaf.notAfter, now);
    const nb = Date.parse(leaf.notBefore);
    if (days === null) add('exp', 'info', 'exp.unknown');
    else if (nb > now) { add('exp', 'error', 'exp.notyet', { date: leaf.notBefore }); fail('NET::ERR_CERT_DATE_INVALID', 'v.notyet'); }
    else if (days < 0) { add('exp', 'error', 'exp.expired', { date: leaf.notAfter, days: -days }); fail('NET::ERR_CERT_DATE_INVALID', 'v.expired'); }
    else if (days <= WARN_DAYS) add('exp', 'warn', 'exp.soon', { date: leaf.notAfter, days });
    else add('exp', 'ok', 'exp.ok', { date: leaf.notAfter, days });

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
      else if (untrusted && !hardFail) { add('chain', 'error', 'chain.untrusted'); fail('NET::ERR_CERT_AUTHORITY_INVALID', 'v.untrusted'); }
      else if (ci.complete === false) add('chain', 'warn', 'chain.incomplete', { missing: ci.missingIssuer?.subject || '' });
      else if (ci.ordered === false) add('chain', 'warn', 'chain.order');
      else if (!untrusted) add('chain', 'ok', 'chain.ok', { n: ci.count });

      // Chrome's 398-day limit applies to publicly trusted certificates only.
      const lifetime = (Date.parse(leaf.notAfter) - nb) / DAY;
      if (httpsWorks && lifetime > MAX_VALIDITY_DAYS + 1 && nb > Date.UTC(2020, 8, 1)) {
        add('life', 'error', 'life.long', { days: Math.round(lifetime) });
        fail('NET::ERR_CERT_VALIDITY_TOO_LONG', 'v.toolong');
      }

      // Revocation (Chrome only enforces CRLSets; Firefox/Safari enforce more)
      const rev = r.revocation || {};
      const st = [rev.staple, rev.ocsp, rev.crl].filter(Boolean);
      if (st.some((x) => x.status === 'revoked')) { add('rev', 'error', 'rev.revoked'); fail('NET::ERR_CERT_REVOKED', 'v.revoked'); }
      else if (st.some((x) => x.status === 'good')) add('rev', 'ok', 'rev.good', { src: [rev.staple?.status === 'good' && 'OCSP Staple', rev.ocsp?.status === 'good' && 'OCSP', rev.crl?.status === 'good' && 'CRL'].filter(Boolean).join(' / ') });
      else if (httpsWorks) add('rev', 'info', 'rev.unknown');

      // Certificate Transparency (Chrome requires it for publicly-trusted certs)
      if (!selfSigned && !(leaf.sctCount > 0) && !tls.sct && !hardFail && httpsWorks) add('ct', 'warn', 'ct.none');
    } else if (untrusted && !hardFail) {
      add('chain', 'error', 'chain.untrusted'); fail('NET::ERR_CERT_AUTHORITY_INVALID', 'v.untrusted');
    }
  } else if (!hardFail && !httpsWorks) {
    add('cert', 'error', 'cert.none');
    fail('ERR_SSL_PROTOCOL_ERROR', 'v.protocol');
  } else if (!hardFail) {
    add('cert', 'warn', 'cert.unknown'); // HTTPS works but no certificate data: never claim "fine"
  }

  // --- HTTP response ---
  if (httpsWorks && typeof https.status === 'number') {
    if (https.status >= 500) add('http', 'warn', 'http.5xx', { status: https.status });
    else if (https.status >= 300 && https.status < 400) add('http', 'ok', 'http.redirect', { status: https.status, location: https.location || '' });
    else if (https.status >= 400) add('http', 'info', 'http.4xx', { status: https.status });
    else add('http', 'ok', 'http.ok', { status: https.status, ms: https.ms });
  } else if (https.ok === false && /^cloudflare_5\d\d$/.test(https.error || '')) {
    add('http', 'error', 'http.cf', { status: https.status });
    fail(null, 'v.cf');
  } else if (https.ok === false && ['request_failed', 'timeout'].includes(https.error) && !hardFail) {
    // Our raw probe looked fine (or could not run), but a real HTTPS request failed (after one retry).
    add('http', tls.ok ? 'warn' : 'error', https.error === 'timeout' ? 'http.timeout' : 'http.neterr');
    if (!tls.ok) fail(https.error === 'timeout' ? 'ERR_CONNECTION_TIMED_OUT' : 'ERR_CONNECTION_FAILED', https.error === 'timeout' ? 'v.timeout' : 'v.connect');
  }
  if (r.http && r.http.ok && !r.http.redirectsToHttps && !hardFail) add('redir', 'info', 'redir.none');
  if (httpsWorks && !https.hsts && !hardFail && https.status < 400) add('hsts', 'info', 'hsts.none');

  domainChecks(false);
  return finish();

  /** Registration (RDAP/WHOIS), delegation and DNSSEC. `dnsFailed` decides whether these explain an outage. */
  function domainChecks(dnsFailed) {
    const NR = dnsFailed ? 'ERR_NAME_NOT_RESOLVED' : null;
    if (dns.dnssecBroken === true) { add('dnssec', 'error', 'dnssec.broken'); fail(NR, 'v.dnssec'); }
    else if (dns.ad) add('dnssec', 'ok', 'dnssec.ok');

    const dom = r.domain;
    if (dom && dom.registered === false) {
      if (dnsFailed) { add('dom', 'error', 'dom.unregistered', { domain: dom.domain }); fail(NR, 'v.unregistered'); }
      else add('dom', 'info', 'dom.unknown');
    } else if (dom && dom.registered) {
      const st = (dom.statuses || []).map((x) => x.toLowerCase());
      const has = (...k) => k.some((x) => st.includes(x.toLowerCase()));
      const list = (dom.statuses || []).join(', ');
      domainDays = dom.expires ? daysLeft(dom.expires, now) : null;
      if (has('serverHold', 'clientHold')) { add('dom', 'error', 'dom.hold', { status: list }); fail(NR, 'v.hold'); }
      else if (has('redemptionPeriod')) { add('dom', 'error', 'dom.redemption'); fail(NR, 'v.domexpired'); }
      else if (has('pendingDelete', 'deleted')) { add('dom', 'error', 'dom.pendingDelete'); fail(NR, 'v.domexpired'); }
      else if (has('suspended', 'toBeSuspended')) { add('dom', 'error', 'dom.suspended', { status: list }); fail(NR, 'v.hold'); }
      else if (has('inactive')) { add('dom', 'error', 'dom.inactive'); fail(NR, 'v.ns'); }
      if (domainDays !== null && domainDays < 0) { add('domexp', 'error', 'dom.expired', { date: dom.expires, days: -domainDays }); fail(NR, 'v.domexpired'); }
      else if (domainDays !== null && domainDays <= WARN_DAYS) add('domexp', 'warn', 'dom.soon', { date: dom.expires, days: domainDays });
      else if (domainDays !== null) add('domexp', 'ok', 'dom.ok', { domain: dom.domain, date: dom.expires, days: domainDays });
      else add('domexp', 'ok', 'dom.okNoDate', { domain: dom.domain });
    } else if (dom) add('dom', 'info', 'dom.unknown');

    const del = r.delegation;
    if (del && !(dom && dom.registered === false)) {
      const sv = (del.servers || []);
      const tested = sv.filter((x) => !['skipped', 'private'].includes(x.status));
      const by = (st) => tested.filter((x) => x.status === st).map((x) => x.name);
      if (!sv.length && !(del.dnsNs || []).length) { add('ns', 'error', 'ns.none'); fail(NR, 'v.ns'); }
      else {
        const ok = by('ok'), unres = by('unresolvable'), lame = [...by('lame'), ...by('error')], tout = by('timeout');
        if (tested.length && !ok.length && (unres.length || lame.length)) {
          add('ns', 'error', 'ns.alllame', { ns: [...unres, ...lame].join(', ') }); fail(NR, 'v.ns');
        } else {
          if (unres.length) add('ns', 'warn', 'ns.unresolvable', { ns: unres.join(', ') });
          if (lame.length) add('ns', 'warn', 'ns.lame', { ns: lame.join(', ') });
          if (tout.length && !ok.length) add('ns', 'info', 'ns.tcp', { ns: tout.join(', ') });
          if (ok.length) add('ns', 'ok', 'ns.ok', { n: ok.length, ns: ok.slice(0, 4).join(', ') + (ok.length > 4 ? ' …' : '') });
          else if (!tested.length) add('ns', 'info', 'ns.skipped', { ns: sv.map((x) => x.name).slice(0, 4).join(', ') });
        }
        if (del.nsMatch === false) add('nsmatch', 'warn', 'ns.mismatch', { missing: (del.missingInZone || []).join(', '), dns: (del.dnsNs || []).join(', ') });
      }
    }
  }

  function finish() {
    let level = 'ok';
    for (const c of checks) if (RANK[c.level] > RANK[level]) level = c.level;
    if (hardFail) level = 'error';
    if (!headline) {
      const warns = checks.filter((c) => c.level === 'warn');
      if (level === 'warn' && warns.every((c) => c.id === 'exp' || c.id === 'domexp') && warns.some((c) => c.id === 'exp')) headline = 'v.soon';
      else if (level === 'warn' && warns.every((c) => c.id === 'domexp')) headline = 'v.domsoon';
      else if (level === 'warn' && warns.every((c) => c.id === 'http' && (c.key === 'http.timeout' || c.key === 'http.neterr'))) headline = 'v.httpunknown';
      else if (level === 'warn' && warns.some((c) => c.id === 'cert')) headline = 'v.partial';
      else if (level === 'warn' && warns.some((c) => c.id === 'chain')) headline = 'v.chain';
      else if (level === 'warn') headline = 'v.warn';
      else headline = 'v.ok';
    }
    const ORDER = ['dns', 'dnssec', 'dom', 'domexp', 'ns', 'nsmatch'];
    const rank = (c) => { const i = ORDER.indexOf(c.id); return i < 0 ? ORDER.length : i; };
    checks.sort((a, b) => rank(a) - rank(b)); // stable: everything else keeps its order
    return { level, days, chromeError, headline, checks, domainDays, domainExpires: r.domain?.expires || null };
  }
}
