import { test } from 'node:test';
import assert from 'node:assert/strict';
import { diagnoseMail } from '../site/src/maildiag.js';

const good = () => ({
  domain: 'example.com',
  mx: { records: [{ pref: 10, host: 'mx.example.com', resolvable: true, ips: ['192.0.2.1'] }], ptr: { ip: '192.0.2.1', ptr: 'mx.example.com', fcrdns: true } },
  spf: { records: ['v=spf1 include:_spf.example.net -all'], record: 'v=spf1 include:_spf.example.net -all', lookups: 1, missing: [], syntax: [], loops: [], nestedPassAll: [], all: '-all' },
  dkim: { probed: 46, selectors: [{ selector: 's1', keyType: 'rsa', bits: 2048 }] },
  dmarc: { records: ['v=DMARC1; p=reject; rua=mailto:d@example.com'], record: 'v=DMARC1; p=reject; rua=mailto:d@example.com', errors: [], warnings: [], policy: 'reject', effectivePolicy: 'reject', pct: 100, rua: ['d@example.com'], ruaAuth: [] },
  mtaSts: { txt: null }, tlsRpt: null, bimi: null,
});
const keys = (d, lvl) => d.checks.filter((c) => c.level === lvl).map((c) => c.key);

test('well configured domain', () => {
  const d = diagnoseMail(good());
  assert.equal(d.level, 'ok');
  assert.deepEqual(d.chips, { mx: 'ok', spf: 'ok', dkim: 'ok', dmarc: 'ok' });
  assert.ok(keys(d, 'ok').includes('mail.req.ok'));
});

test('SPF problems are errors and block req.ok', () => {
  const m = good();
  Object.assign(m.spf, { lookups: 12, all: '+all', missing: ['gone.example'], loops: ['example.com'], nestedPassAll: ['bad.example'] });
  const d = diagnoseMail(m);
  assert.equal(d.chips.spf, 'error');
  assert.deepEqual(keys(d, 'error').sort(), ['spf.includeMissing', 'spf.includePassAll', 'spf.lookups', 'spf.loop', 'spf.passAll']);
  assert.ok(keys(d, 'warn').includes('mail.req.missing'));
  assert.ok(!keys(d, 'ok').includes('spf.ok'));
});

test('incomplete or DNS-failed SPF is never "ok" and never "missing"', () => {
  const m = good(); m.spf.incomplete = true; m.spf.lookups = 9;
  const d = diagnoseMail(m);
  assert.ok(keys(d, 'warn').includes('spf.incomplete'));
  assert.ok(!keys(d, 'ok').includes('spf.ok') && !keys(d, 'ok').includes('mail.req.ok'));
  const f = good(); f.spf = { dnsError: true, records: [] };
  const df = diagnoseMail(f);
  assert.equal(df.chips.spf, 'info'); assert.ok(!df.checks.some((c) => c.key === 'mail.req.missing'));
});

test('neutral via redirect, quoted records', () => {
  const m = good(); Object.assign(m.spf, { all: '?all', allVia: '_spf.mail.example', hasRedirect: true });
  assert.ok(keys(diagnoseMail(m), 'warn').includes('spf.neutral'));
  const q = good(); q.spf = { records: [], quoted: true }; q.dmarc = { records: [], quoted: true };
  const dq = diagnoseMail(q);
  assert.ok(keys(dq, 'error').includes('spf.quoted') && keys(dq, 'error').includes('dmarc.quoted'));
});

test('DKIM not found is "unknown", not "missing"', () => {
  const m = good(); m.dkim = { probed: 46, selectors: [] };
  const d = diagnoseMail(m);
  assert.equal(d.chips.dkim, 'info');
  assert.ok(keys(d, 'info').includes('mail.req.dkimUnknown'));
  assert.ok(!d.checks.some((c) => c.key === 'mail.req.missing'));
});

test('non-sending domain (v=spf1 -all) skips the DKIM requirement', () => {
  const m = good(); Object.assign(m.spf, { record: 'v=spf1 -all', records: ['v=spf1 -all'], includes: [], nonSending: true }); m.dkim = { probed: 46, selectors: [] };
  const d = diagnoseMail(m);
  assert.ok(keys(d, 'info').includes('mail.nonSending'));
  assert.ok(!d.checks.some((c) => c.id === 'dkim'));
});

test('DMARC: tag typos are warnings, sp= applies to inherited, missing DMARC', () => {
  const m = good(); m.dmarc.warnings = ['rua=dmarc@example.com'];
  const d = diagnoseMail(m);
  assert.equal(d.chips.dmarc, 'warn'); assert.ok(keys(d, 'ok').includes('dmarc.ok'));
  const i = good(); Object.assign(i.dmarc, { inherited: true, source: 'example.com', policy: 'reject', effectivePolicy: 'none' });
  assert.ok(keys(diagnoseMail(i), 'warn').includes('dmarc.pnone'));
  const n = good(); n.dmarc = { records: [] };
  assert.equal(diagnoseMail(n).checks.find((c) => c.key === 'mail.req.missing').params.missing, 'DMARC');
});

test('MX problems, DNS errors, null MX, NXDOMAIN and unused domains', () => {
  const m = good(); m.mx.records = [{ pref: 10, host: 'mx.example.com', resolvable: false, ips: [] }];
  assert.equal(diagnoseMail(m).chips.mx, 'error');
  const e = good(); e.mx.records = [{ pref: 10, host: 'mx.example.com', resolvable: null, dnsError: true }];
  assert.notEqual(diagnoseMail(e).chips.mx, 'error');
  const n = good(); n.mx = { nullMx: true, records: [] };
  assert.equal(diagnoseMail(n).chips.mx, 'info');
  const x = diagnoseMail({ domain: 'nope.example', mx: { nxdomain: true, records: [] } });
  assert.equal(x.level, 'error'); assert.equal(x.checks[0].key, 'mail.nxdomain');
  const u = diagnoseMail({ domain: 'site.github.io', mx: { records: [] }, spf: { records: [] }, dmarc: { records: [] }, dkim: { selectors: [] } });
  assert.equal(u.checks[0].key, 'mail.unused'); assert.deepEqual(u.chips, { mx: 'na', spf: 'na', dkim: 'na', dmarc: 'na' });
});

test('MTA-STS enforce mismatch is an error, mode none is not', () => {
  const m = good(); m.mtaSts = { txt: 'v=STSv1; id=1', policy: { mode: 'enforce', mx: ['other.example.net'], errors: [] }, uncovered: ['mx.example.com'] };
  assert.ok(keys(diagnoseMail(m), 'error').includes('mtasts.mismatch'));
  m.mtaSts.policy.mode = 'none';
  assert.ok(!diagnoseMail(m).checks.some((c) => c.key === 'mtasts.mismatch'));
});
