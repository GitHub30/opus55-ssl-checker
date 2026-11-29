import { test } from 'node:test';
import assert from 'node:assert/strict';
import { diagnoseMail } from '../site/src/maildiag.js';

const good = () => ({
  domain: 'example.com',
  mx: { records: [{ pref: 10, host: 'mx.example.com', resolvable: true, ips: ['192.0.2.1'] }], ptr: { ip: '192.0.2.1', ptr: 'mx.example.com', fcrdns: true } },
  spf: { records: ['v=spf1 include:_spf.example.net -all'], record: 'v=spf1 include:_spf.example.net -all', lookups: 1, voids: [], missing: [], syntax: [], all: '-all' },
  dkim: { probed: 18, selectors: [{ selector: 's1', keyType: 'rsa', bits: 2048 }] },
  dmarc: { records: ['v=DMARC1; p=reject; rua=mailto:d@example.com'], record: 'v=DMARC1; p=reject; rua=mailto:d@example.com', errors: [], policy: 'reject', pct: 100, rua: ['d@example.com'], ruaAuth: [] },
  mtaSts: { txt: null }, tlsRpt: null, bimi: null,
});
const ids = (d, lvl) => d.checks.filter((c) => c.level === lvl).map((c) => c.key);

test('well configured domain', () => {
  const d = diagnoseMail(good());
  assert.equal(d.level, 'ok');
  assert.deepEqual(d.chips, { mx: 'ok', spf: 'ok', dkim: 'ok', dmarc: 'ok' });
  assert.ok(ids(d, 'ok').includes('mail.req.ok'));
});

test('SPF problems', () => {
  const m = good();
  Object.assign(m.spf, { lookups: 12, all: '+all', missing: ['gone.example'] });
  const d = diagnoseMail(m);
  assert.equal(d.chips.spf, 'error');
  assert.deepEqual(ids(d, 'error').sort(), ['spf.includeMissing', 'spf.lookups', 'spf.passAll']);
  assert.ok(ids(d, 'warn').includes('mail.req.missing'));
  const two = good(); two.spf.records.push('v=spf1 -all');
  assert.ok(ids(diagnoseMail(two), 'error').includes('spf.multiple'));
});

test('missing DMARC/DKIM and p=none', () => {
  const m = good(); m.dmarc = { records: [] }; m.dkim = { probed: 18, selectors: [] };
  const d = diagnoseMail(m);
  assert.equal(d.chips.dmarc, 'warn'); assert.equal(d.chips.dkim, 'warn');
  assert.equal(d.checks.find((c) => c.key === 'mail.req.missing').params.missing, 'DKIM, DMARC');
  const n = good(); n.dmarc.policy = 'none';
  assert.ok(ids(diagnoseMail(n), 'warn').includes('dmarc.pnone'));
});

test('MX problems, null MX and NXDOMAIN', () => {
  const m = good(); m.mx.records = [{ pref: 10, host: 'mx.example.com', resolvable: false, ips: [] }];
  assert.equal(diagnoseMail(m).chips.mx, 'error');
  const n = good(); n.mx = { nullMx: true, records: [] };
  const d = diagnoseMail(n);
  assert.equal(d.chips.mx, 'info'); assert.ok(!d.checks.some((c) => c.id === 'req'));
  const x = diagnoseMail({ domain: 'nope.example', mx: { nxdomain: true, records: [] } });
  assert.equal(x.level, 'error'); assert.equal(x.checks[0].key, 'mail.nxdomain');
});

test('DKIM 1024 bit key and MTA-STS mismatch in enforce mode', () => {
  const m = good();
  m.dkim.selectors = [{ selector: 'selector2', keyType: 'rsa', bits: 1024 }];
  m.mtaSts = { txt: 'v=STSv1; id=1', policy: { mode: 'enforce', mx: ['other.example.net'], errors: [] }, uncovered: ['mx.example.com'] };
  const d = diagnoseMail(m);
  assert.equal(d.chips.dkim, 'warn');
  assert.ok(ids(d, 'error').includes('mtasts.mismatch'));
});
