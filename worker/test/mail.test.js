import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseSpfTerms, parseDmarc, parseDkim, parseMtaSts, mxMatches, txtValue, checkSpf, summariseDkim, mailOrgDomain, makeResolver } from '../src/mail.js';

/** Fake DoH: zone = { 'name|TXT': ['rec', ...] | 'NXDOMAIN' | 'FAIL' } */
function fakeDns(zone, budget = 42) {
  let used = 0;
  const q = async (name, type) => {
    if (used >= budget) return { Status: -1, budget: true, err: true };
    used++;
    const v = zone[`${name}|${type}`];
    if (v === 'FAIL') return { Status: -2, err: true };
    if (v === 'NXDOMAIN' || v === undefined) return { Status: v ? 3 : 0, Answer: [], _via: 'google' };
    return { Status: 0, Answer: v.map((data) => ({ type: 16, data })), _via: 'google' };
  };
  q.used = () => used;
  return q;
}

test('TXT decoding per resolver', () => {
  assert.equal(txtValue('"v=spf1 ip4:1.2.3.4 " "-all"'), 'v=spf1 ip4:1.2.3.4 -all');
  assert.equal(txtValue('"a\\"b"'), 'a"b');
  assert.equal(txtValue('"caf\\195\\169"'), 'café');
  assert.equal(txtValue('"\\"v=spf1 -all\\""'), '"v=spf1 -all"'); // literal quotes survive → detected as broken
  assert.equal(txtValue('v=spf1 -all', 'google'), 'v=spf1 -all');
});

test('SPF term parsing incl. dual-cidr and invalid forms', () => {
  const p = parseSpfTerms('v=spf1 +a mx/24 a//64 mx:mail.example.com/24//64 ip4:192.0.2.0/24 ip6:2001:db8::/32 include:_spf.example.net exists:%{i}.x.example ?all redirect=other.example');
  assert.deepEqual(p.errors, []);
  assert.equal(p.redirect, 'other.example');
  assert.deepEqual(parseSpfTerms('v=spf1 ip4:999.1.1.1 ip4:1.2.3.4/40 include: include:x.example/24 mx: redirect= foo:bar -all').errors,
    ['ip4:999.1.1.1', 'ip4:1.2.3.4/40', 'include:', 'include:x.example/24', 'mx:', 'redirect=', 'foo:bar']);
});

test('SPF: shared includes are counted on every evaluation', async () => {
  const dns = fakeDns({
    'ex.com|TXT': ['v=spf1 include:x1.ex.net include:x2.ex.net -all'],
    'x1.ex.net|TXT': ['v=spf1 include:shared.ex.net'],
    'x2.ex.net|TXT': ['v=spf1 include:shared.ex.net'],
    'shared.ex.net|TXT': ['v=spf1 a mx a:b.ex.net mx:c.ex.net'],
  });
  const r = await checkSpf(dns, 'ex.com');
  assert.equal(r.lookups, 12);
});

test('SPF: loops, redirect all and nested +all', async () => {
  const loop = await checkSpf(fakeDns({ 'ex.com|TXT': ['v=spf1 include:ex.com -all'] }), 'ex.com');
  assert.deepEqual(loop.loops, ['ex.com']);
  const red = await checkSpf(fakeDns({ 'yahoo.ex|TXT': ['v=spf1 redirect=_spf.yahoo.ex'], '_spf.yahoo.ex|TXT': ['v=spf1 ip4:192.0.2.1 ?all'] }), 'yahoo.ex');
  assert.equal(red.all, '?all'); assert.equal(red.allVia, '_spf.yahoo.ex');
  const pass = await checkSpf(fakeDns({ 'ex.com|TXT': ['v=spf1 include:bad.ex -all'], 'bad.ex|TXT': ['v=spf1 +all'] }), 'ex.com');
  assert.deepEqual(pass.nestedPassAll, ['bad.ex']);
  const redPass = await checkSpf(fakeDns({ 'ex.com|TXT': ['v=spf1 redirect=bad.ex'], 'bad.ex|TXT': ['v=spf1 +all'] }), 'ex.com');
  assert.equal(redPass.all, '+all');
});

test('SPF: DNS failure and budget are not "missing"', async () => {
  const fail = await checkSpf(fakeDns({ 'ex.com|TXT': ['v=spf1 include:x.ex -all'], 'x.ex|TXT': 'FAIL' }), 'ex.com');
  assert.equal(fail.dnsError, true); assert.deepEqual(fail.missing, []);
  const budget = await checkSpf(fakeDns({ 'ex.com|TXT': ['v=spf1 include:x.ex -all'], 'x.ex|TXT': ['v=spf1 -all'] }, 1), 'ex.com');
  assert.equal(budget.incomplete, true); assert.deepEqual(budget.missing, []);
  const top = await checkSpf(fakeDns({ 'ex.com|TXT': 'FAIL' }), 'ex.com');
  assert.equal(top.dnsError, true); assert.deepEqual(top.records, []);
  const quoted = await checkSpf(fakeDns({ 'ex.com|TXT': ['"v=spf1 include:_spf.google.com ~all"'] }), 'ex.com');
  assert.equal(quoted.quoted, true); assert.deepEqual(quoted.records, []);
  const non = await checkSpf(fakeDns({ 'ex.com|TXT': ['v=spf1 -all'] }), 'ex.com');
  assert.equal(non.nonSending, true);
});

test('resolver retries on the other DoH service and enforces the budget', async () => {
  const calls = [];
  const fetchImpl = async (url) => {
    calls.push(url.split('?')[0]);
    if (url.startsWith('https://cloudflare-dns.com')) throw new Error('timeout');
    return { ok: true, json: async () => ({ Status: 0, Answer: [{ type: 16, data: 'v=spf1 -all' }] }) };
  };
  const dns = makeResolver(3, fetchImpl);
  const j = await dns('ex.com', 'TXT');
  assert.equal(j.err, undefined); assert.equal(j._via, 'google');
  assert.deepEqual(calls, ['https://cloudflare-dns.com/dns-query', 'https://dns.google/resolve']);
  await dns('a.ex', 'TXT');
  assert.equal((await dns('b.ex', 'TXT')).budget, true);
});

test('DMARC parsing: only v/p are fatal', () => {
  const d = parseDmarc('v=DMARC1; p=quarantine; pct=50; rua=mailto:r@ext.example!10m; adkim=s');
  assert.equal(d.policy, 'quarantine'); assert.equal(d.pct, 50); assert.deepEqual(d.rua, ['r@ext.example']); assert.deepEqual(d.errors, []);
  const typo = parseDmarc('v=DMARC1; p=reject; rua=dmarc@example.com; pct=100.0');
  assert.deepEqual(typo.errors, []); assert.deepEqual(typo.warnings, ['pct=100.0', 'rua=dmarc@example.com']);
  assert.equal(parseDmarc('v=DMARC1; p=reject; sp=none').subdomainPolicy, 'none');
  assert.ok(parseDmarc('p=reject; v=DMARC1').errors.length);
  assert.ok(parseDmarc('v=DMARC1; p=block').errors.includes('p=block'));
  assert.ok(parseDmarc('v=DMARC1').errors.includes('p= is required'));
});

test('DKIM key parsing', async () => {
  const kp = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const p = Buffer.from(new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey))).toString('base64');
  assert.equal(parseDkim(`v=DKIM1; k=rsa; p=${p.slice(0, 40)} ${p.slice(40)}`).bits, 2048);
  assert.equal(parseDkim('v=DKIM1; p=').revoked, true);
  assert.equal(parseDkim('v=DKIM1; t=y; p=' + p).testing, true);
  assert.equal(parseDkim('v=DKIM1; p=!!!').error, 'invalid key');
  assert.equal(parseDkim(`v=DKIM1; k=ed25519; p=${Buffer.alloc(32, 7).toString('base64')}`).bits, 256);
  assert.equal(parseDkim(`v=DKIM1; k=ed25519; p=${Buffer.alloc(44, 7).toString('base64')}`).error, 'invalid ed25519 key');
});

test('DKIM wildcard detection tolerates failed probes', () => {
  const sels = Array.from({ length: 20 }, (_, i) => `s${i}`);
  const results = new Map(sels.map((_, i) => [i, i === 3 ? { ok: false } : { ok: true, txts: ['v=DKIM1; p='] }]));
  const d = summariseDkim(sels, results);
  assert.equal(d.wildcard, true); assert.equal(d.selectors.length, 1);
  const none = summariseDkim(['a', 'b'], new Map([[0, { ok: false }], [1, { ok: false }]]));
  assert.equal(none.incomplete, true);
});

test('MTA-STS policy and mx patterns', () => {
  const p = parseMtaSts('version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmx: *.mx.example.net\r\nmax_age: 604800\r\nerrors: x\r\n');
  assert.deepEqual(p.errors, []); assert.equal(p.mode, 'enforce');
  assert.ok(mxMatches('*.mx.example.net', 'a.mx.example.net'));
  assert.ok(!mxMatches('*.mx.example.net', 'a.b.mx.example.net'));
  assert.ok(parseMtaSts('version: STSv1\nmode: sometimes').errors.includes('mode'));
});

test('mail domain stays on hosted sites instead of the provider', () => {
  assert.equal(mailOrgDomain('ssl-checker-api.6u.workers.dev'), '6u.workers.dev');
  assert.equal(mailOrgDomain('github30.github.io'), 'github30.github.io');
  assert.equal(mailOrgDomain('www.example.co.jp'), 'example.co.jp');
  assert.equal(mailOrgDomain('foo.sakura.ne.jp'), 'foo.sakura.ne.jp');
});
