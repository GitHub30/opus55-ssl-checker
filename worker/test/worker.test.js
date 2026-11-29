import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseCertificate, hostMatches } from '../src/x509.js';
import { normalizeTarget } from '../src/target.js';
import { FlightParser, buildClientHello } from '../src/tls.js';

function makeCert() {
  const dir = mkdtempSync(join(tmpdir(), 'cert-'));
  const cfg = join(dir, 'c.cnf');
  execFileSync('sh', ['-c', `cat > ${cfg} <<'X'
[req]
distinguished_name=dn
x509_extensions=v3
prompt=no
[dn]
CN=www.example.com
O=Example Inc
C=JP
[v3]
subjectAltName=DNS:www.example.com,DNS:*.example.org,IP:192.0.2.1
authorityInfoAccess=OCSP;URI:http://ocsp.example.com,caIssuers;URI:http://ca.example.com/ca.der
crlDistributionPoints=URI:http://crl.example.com/ca.crl
basicConstraints=critical,CA:FALSE
X
openssl req -x509 -newkey rsa:2048 -nodes -keyout ${dir}/k.pem -days 90 -config ${cfg} -outform DER -out ${dir}/c.der 2>/dev/null`]);
  return readFileSync(join(dir, 'c.der'));
}

test('parses a certificate', () => {
  const c = parseCertificate(new Uint8Array(makeCert()));
  assert.equal(c.subject.CN, 'www.example.com');
  assert.equal(c.subject.O, 'Example Inc');
  assert.deepEqual(c.sans, ['www.example.com', '*.example.org']);
  assert.deepEqual(c.ipSans, ['192.0.2.1']);
  assert.deepEqual(c.ocsp, ['http://ocsp.example.com']);
  assert.deepEqual(c.caIssuers, ['http://ca.example.com/ca.der']);
  assert.deepEqual(c.crl, ['http://crl.example.com/ca.crl']);
  assert.equal(c.keyType, 'RSA');
  assert.equal(c.keyBits, 2048);
  assert.equal(c.sigAlg, 'SHA256-RSA');
  assert.equal(c.selfIssued, true);
  assert.equal(c.isCA, false);
  assert.ok(hostMatches(c, 'www.example.com'));
  assert.ok(hostMatches(c, 'a.example.org'));
  assert.ok(!hostMatches(c, 'a.b.example.org'));
  assert.ok(!hostMatches(c, 'example.org'));
  assert.ok(hostMatches(c, '192.0.2.1'));
});

test('rejects garbage without throwing out of bounds', () => {
  assert.throws(() => parseCertificate(new Uint8Array([0x30, 0x82, 0xff, 0xff, 1, 2])));
  assert.throws(() => parseCertificate(new Uint8Array([0x04, 0x01, 0x00])));
});

test('normalizeTarget', () => {
  assert.deepEqual(normalizeTarget('https://Example.COM/x'), { host: 'example.com', port: 443, isIp: false });
  assert.deepEqual(normalizeTarget('example.com:8443'), { host: 'example.com', port: 8443, isIp: false });
  for (const bad of ['localhost', '127.0.0.1', '10.0.0.1', '169.254.169.254', 'example.com:22', 'example.com:25', 'a', 'foo.internal', 'x'.repeat(400)]) {
    assert.equal(normalizeTarget(bad), null, bad);
  }
});

test('ClientHello is a TLS record with SNI', () => {
  const h = buildClientHello('example.com');
  assert.equal(h[0], 0x16);
  assert.equal((h[3] << 8 | h[4]), h.length - 5);
  assert.ok(Buffer.from(h).includes(Buffer.from('example.com')));
});

test('FlightParser handles fragmented records and alerts', () => {
  const der = new Uint8Array(makeCert());
  const sh = [2, 0, 0, 0]; // placeholder, fill below
  const shBody = [3, 3, ...new Array(32).fill(1), 0, 0xc0, 0x2f, 0, 0, 5, 0xff, 0x01, 0, 1, 0];
  sh[3] = shBody.length;
  const certList = [0, (der.length >> 8) & 255, der.length & 255, ...der];
  const certMsg = [11, 0, (certList.length + 3) >> 8, (certList.length + 3) & 255, 0, certList.length >> 8, certList.length & 255, ...certList];
  const done = [14, 0, 0, 0];
  const hs = [...sh, ...shBody, ...certMsg, ...done];
  const rec = new Uint8Array([0x16, 3, 3, hs.length >> 8, hs.length & 255, ...hs]);
  const p = new FlightParser();
  let finished = false;
  for (let i = 0; i < rec.length; i += 7) finished = p.push(rec.subarray(i, i + 7)) || finished;
  assert.ok(finished);
  assert.equal(p.result.version, 'TLS 1.2');
  assert.equal(p.result.cipher, 'ECDHE-RSA-AES128-GCM-SHA256');
  assert.equal(p.result.secureRenegotiation, true);
  assert.equal(p.result.certs.length, 1);
  const a = new FlightParser();
  assert.throws(() => a.push(new Uint8Array([21, 3, 3, 0, 2, 2, 70])), /protocol_version/);
  assert.throws(() => new FlightParser().push(new TextEncoder().encode('HTTP/1.1 400 Bad')), /not TLS/);
});

test('FlightParser stays linear on 1-byte records and rejects huge declared messages', async () => {
  const { FlightParser } = await import('../src/tls.js');
  const p = new FlightParser();
  const hdr = [11, 0xff, 0xff, 0xff];
  assert.throws(() => { for (const b of hdr) p.push(new Uint8Array([0x16, 3, 3, 0, 1, b])); }, /too large/);
  const q = new FlightParser();
  const t0 = performance.now();
  q.push(new Uint8Array([0x16, 3, 3, 0, 4, 11, 0, 0xff, 0xf0]));
  for (let i = 0; i < 40000; i++) q.push(new Uint8Array([0x16, 3, 3, 0, 1, 0]));
  assert.ok(performance.now() - t0 < 300);
});

test('CRL parsing compares only revoked serials and issuer', async () => {
  const { crlStatus, safeFetchUrl } = await import('../src/ocsp.js');
  const { enc } = await import('../src/der.js');
  const issuer = enc(0x30, enc(0x31, enc(0x30, [0x06, 0x03, 0x55, 0x04, 0x03, ...enc(0x0c, [0x43, 0x41])])));
  const t = (s) => enc(0x17, [...new TextEncoder().encode(s)]);
  const serial = enc(0x02, [0x05]);
  const mk = (revoked) => new Uint8Array(enc(0x30, [...enc(0x30, [...enc(0x02, [1]), ...enc(0x30, [0x06, 0x01, 0x2a]), ...issuer,
    ...t('260101000000Z'), ...t('491231000000Z'), ...(revoked.length ? enc(0x30, revoked.flatMap((r) => enc(0x30, [...enc(0x02, r), ...t('260101000000Z')]))) : [])]),
    ...enc(0x30, [0x06, 0x01, 0x2a]), ...enc(0x03, [0])]));
  const leaf = { _issuerDer: new Uint8Array(issuer), _serialDer: new Uint8Array(serial) };
  assert.equal(crlStatus(mk([[0x07], [0x05]]), leaf).status, 'revoked');
  assert.equal(crlStatus(mk([[0x07]]), leaf).status, 'good');
  assert.equal(crlStatus(mk([[0x05]]), { ...leaf, _issuerDer: new Uint8Array([0x30, 0]) }).status, 'error');
  assert.equal(safeFetchUrl('http://ocsp.example.com/x'), 'http://ocsp.example.com/x');
  for (const u of ['ldap://x/y', 'http://x.com:8080/', 'http://10.0.0.1/', 'http://u:p@x.com/', 'file:///etc']) assert.equal(safeFetchUrl(u), null, u);
});

test('CA URL allowlist', async () => {
  const { isCaUrl } = await import('../src/check.js');
  assert.ok(isCaUrl('http://r10.c.lencr.org/'));
  assert.ok(isCaUrl('http://ocsp.digicert.com'));
  assert.ok(!isCaUrl('http://evil-lencr.org/'));
  assert.ok(!isCaUrl('http://lencr.org.evil.com/'));
});
