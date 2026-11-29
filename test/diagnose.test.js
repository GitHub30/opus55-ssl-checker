import { test } from 'node:test';
import assert from 'node:assert/strict';
import { diagnose } from '../site/src/diagnose.js';

const NOW = Date.UTC(2026, 10, 29);
const base = (leaf = {}, extra = {}) => ({
  host: 'example.com', port: 443,
  dns: { ok: true, status: 'NOERROR', a: ['1.2.3.4'], aaaa: [], cname: [] },
  tls: { ok: true, version: 'TLS 1.2', cipher: 'X' },
  https: { ok: true, status: 200, hsts: 'max-age=1' },
  http: { ok: true, redirectsToHttps: true },
  chainInfo: { ordered: true, complete: true, count: 2 },
  revocation: { ocsp: { status: 'good' } },
  chain: [{ subject: { CN: 'example.com' }, issuer: { CN: 'CA' }, notBefore: '2026-10-01T00:00:00Z', notAfter: '2027-01-01T00:00:00Z',
    sans: ['example.com'], hostMatch: true, sigAlg: 'SHA256-RSA', keyType: 'RSA', keyBits: 2048, sctCount: 2, selfIssued: false, ...leaf }],
  ...extra,
});

test('healthy', () => { const d = diagnose(base(), NOW); assert.equal(d.level, 'ok'); assert.equal(d.days, 33); });
test('≤30 days warns', () => { const d = diagnose(base({ notAfter: '2026-12-27T23:59:59Z' }), NOW); assert.equal(d.level, 'warn'); assert.equal(d.headline, 'v.soon'); assert.equal(d.days, 28); });
test('expired', () => { const d = diagnose(base({ notBefore: '2025-01-01T00:00:00Z', notAfter: '2025-03-01T00:00:00Z' }), NOW); assert.equal(d.chromeError, 'NET::ERR_CERT_DATE_INVALID'); });
test('name mismatch', () => { assert.equal(diagnose(base({ hostMatch: false }), NOW).chromeError, 'NET::ERR_CERT_COMMON_NAME_INVALID'); });
test('revoked', () => { assert.equal(diagnose(base({}, { revocation: { crl: { status: 'revoked' } } }), NOW).chromeError, 'NET::ERR_CERT_REVOKED'); });
test('nxdomain', () => { assert.equal(diagnose({ host: 'x.example', dns: { ok: false, status: 'NXDOMAIN' } }, NOW).chromeError, 'ERR_NAME_NOT_RESOLVED'); });
test('refused', () => { assert.equal(diagnose({ ...base(), chain: undefined, tls: { ok: false, code: 'refused' }, https: { ok: false, error: 'x' } }, NOW).chromeError, 'ERR_CONNECTION_REFUSED'); });
test('self-signed', () => { assert.equal(diagnose(base({ selfIssued: true }, { chainInfo: { count: 1, complete: true, ordered: true } }), NOW).chromeError, 'NET::ERR_CERT_AUTHORITY_INVALID'); });
test('incomplete chain is a warning', () => { const d = diagnose(base({}, { chainInfo: { ordered: true, complete: false, count: 1 } }), NOW); assert.equal(d.level, 'warn'); assert.equal(d.headline, 'v.chain'); });
test('untrusted via 526', () => { assert.equal(diagnose(base({}, { https: { ok: false, status: 526, error: 'invalid_certificate' } }), NOW).chromeError, 'NET::ERR_CERT_AUTHORITY_INVALID'); });
test('cloudflare CT fallback is ok', () => {
  const d = diagnose(base({ fromCT: 'certspotter', serial: undefined }, { tls: { ok: false, code: 'cf_blocked', cfProxied: true }, revocation: undefined, chainInfo: undefined }), NOW);
  assert.equal(d.level, 'ok');
});
test('CF-proxied site with broken origin is an error', () => {
  const d = diagnose(base({ fromCT: 'certspotter' }, { tls: { ok: false, code: 'cf_blocked', cfProxied: true }, https: { ok: false, status: 522, error: 'cloudflare_522' }, revocation: undefined, chainInfo: undefined }), NOW);
  assert.equal(d.level, 'error'); assert.equal(d.headline, 'v.cf');
});
test('handshake failure with strict client (DHE only) is an error', () => {
  assert.equal(diagnose(base({}, { https: { ok: false, status: 525, error: 'ssl_handshake_failed' } }), NOW).chromeError, 'ERR_SSL_VERSION_OR_CIPHER_MISMATCH');
});
test('untrusted long-lived cert is reported untrusted, not too long', () => {
  const d = diagnose(base({ notBefore: '2023-01-01T00:00:00Z', notAfter: '2028-01-01T00:00:00Z' }, { https: { ok: false, status: 526, error: 'invalid_certificate' } }), NOW);
  assert.equal(d.chromeError, 'NET::ERR_CERT_AUTHORITY_INVALID');
});
test('raw socket timeout but HTTPS works is not an outage (warn only)', () => {
  const d = diagnose({ ...base(), chain: undefined, tls: { ok: false, code: 'timeout' } }, NOW);
  assert.notEqual(d.level, 'error');
});
test('expiring soon + other warning does not claim only expiry', () => {
  const d = diagnose(base({ notAfter: '2026-12-10T00:00:00Z' }, { chainInfo: { ordered: true, complete: false, count: 1 } }), NOW);
  assert.equal(d.headline, 'v.chain');
});
test('missing notAfter gives null days', () => { assert.equal(diagnose(base({ notAfter: undefined }), NOW).days, null); });
test('probe failure without cert data is never reported as fine', () => {
  const d = diagnose({ ...base(), chain: undefined, revocation: undefined, chainInfo: undefined, tls: { ok: false, code: 'timeout' } }, NOW);
  assert.equal(d.level, 'warn'); assert.equal(d.headline, 'v.partial'); assert.equal(d.days, null);
});
test('unregistered domain is the headline for NXDOMAIN', () => {
  const d = diagnose({ host: 'nope.com', dns: { ok: false, status: 'NXDOMAIN' }, domain: { domain: 'nope.com', registered: false } }, NOW);
  assert.equal(d.headline, 'v.unregistered'); assert.equal(d.chromeError, 'ERR_NAME_NOT_RESOLVED'); assert.equal(d.checks[0].id, 'dns');
});
test('serverHold / redemption / expired domains', () => {
  const mk = (dom) => diagnose({ host: 'x.com', dns: { ok: false, status: 'NXDOMAIN' }, domain: { domain: 'x.com', registered: true, ...dom } }, NOW);
  assert.equal(mk({ statuses: ['serverHold'], expires: '2027-01-01T00:00:00Z' }).headline, 'v.hold');
  assert.equal(mk({ statuses: ['redemptionPeriod'] }).headline, 'v.domexpired');
  assert.equal(mk({ statuses: [], expires: '2026-11-01T00:00:00Z' }).headline, 'v.domexpired');
});
test('DNSSEC failure and lame delegation', () => {
  assert.equal(diagnose({ host: 'x.org', dns: { ok: false, status: 'SERVFAIL', dnssecBroken: true } }, NOW).headline, 'v.dnssec');
  const d = diagnose({ host: 'x.org', dns: { ok: false, status: 'SERVFAIL' }, domain: { domain: 'x.org', registered: true, statuses: [], expires: '2028-01-01T00:00:00Z' },
    delegation: { servers: [{ name: 'ns1.x.net', status: 'lame' }, { name: 'ns2.x.net', status: 'unresolvable' }], dnsNs: [] } }, NOW);
  assert.equal(d.headline, 'v.ns');
});
test('healthy site with domain expiring soon', () => {
  const d = diagnose(base({}, { domain: { domain: 'example.com', registered: true, statuses: [], expires: '2026-12-10T00:00:00Z' },
    delegation: { servers: [{ name: 'a', status: 'ok', serial: 1 }], dnsNs: ['a'], nsMatch: true } }), NOW);
  assert.equal(d.level, 'warn'); assert.equal(d.headline, 'v.domsoon'); assert.equal(d.domainDays, 11);
});
