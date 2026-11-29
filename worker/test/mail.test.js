import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseSpfTerms, parseDmarc, parseDkim, parseMtaSts, mxMatches, txtValue } from '../src/mail.js';

test('TXT character-strings are joined', () => {
  assert.equal(txtValue('"v=spf1 ip4:1.2.3.4 " "-all"'), 'v=spf1 ip4:1.2.3.4 -all');
  assert.equal(txtValue('"a\\"b"'), 'a"b');
});

test('SPF term parsing', () => {
  const p = parseSpfTerms('v=spf1 +a mx/24 ip4:192.0.2.0/24 ip6:2001:db8::/32 include:_spf.example.net exists:%{i}.x.example ?all redirect=other.example');
  assert.deepEqual(p.mechanisms.map((m) => m.q + m.name), ['+a', '+mx', '+ip4', '+ip6', '+include', '+exists', '?all']);
  assert.equal(p.redirect, 'other.example');
  assert.deepEqual(parseSpfTerms('v=spf1 ip4:999.1 include: foo:bar -all').errors, ['ip4:999.1', 'include:', 'foo:bar']);
});

test('DMARC parsing', () => {
  const d = parseDmarc('v=DMARC1; p=quarantine; pct=50; rua=mailto:r@ext.example!10m; adkim=s');
  assert.equal(d.policy, 'quarantine'); assert.equal(d.pct, 50); assert.deepEqual(d.rua, ['r@ext.example']); assert.deepEqual(d.errors, []);
  assert.ok(parseDmarc('p=reject; v=DMARC1').errors.length);
  assert.ok(parseDmarc('v=DMARC1; p=block').errors.includes('p=block'));
  assert.ok(parseDmarc('v=DMARC1').errors.includes('p= is required'));
});

test('DKIM key parsing', async () => {
  const { publicKey } = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']).then(async (k) => ({ publicKey: new Uint8Array(await crypto.subtle.exportKey('spki', k.publicKey)) }));
  const p = Buffer.from(publicKey).toString('base64');
  assert.equal(parseDkim(`v=DKIM1; k=rsa; p=${p}`).bits, 2048);
  assert.equal(parseDkim('v=DKIM1; p=').revoked, true);
  assert.equal(parseDkim('v=DKIM1; t=y; p=' + p).testing, true);
  assert.equal(parseDkim('v=DKIM1; p=!!!').error, 'invalid key');
});

test('MTA-STS policy and mx patterns', () => {
  const p = parseMtaSts('version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmx: *.mx.example.net\r\nmax_age: 604800\r\n');
  assert.deepEqual(p.errors, []); assert.equal(p.mode, 'enforce');
  assert.ok(mxMatches('*.mx.example.net', 'a.mx.example.net'));
  assert.ok(!mxMatches('*.mx.example.net', 'a.b.mx.example.net'));
  assert.ok(parseMtaSts('version: STSv1\nmode: sometimes').errors.includes('mode'));
});
