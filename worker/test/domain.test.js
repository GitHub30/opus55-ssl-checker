import { test } from 'node:test';
import assert from 'node:assert/strict';
import { registrableDomain, parseWhois, parseRdap, normStatus } from '../src/domain.js';
import { buildQuery, parseResponse } from '../src/dnstcp.js';

test('registrable domain', () => {
  assert.equal(registrableDomain('www.shop.example.co.jp'), 'example.co.jp');
  assert.equal(registrableDomain('a.b.example.com'), 'example.com');
  assert.equal(registrableDomain('example.com.vn'), 'example.com.vn');
  assert.equal(registrableDomain('x.example.jp'), 'example.jp');
  assert.equal(registrableDomain('github.com'), 'github.com');
});

test('JPRS whois (English)', () => {
  const w = parseWhois(`[ JPRS database provides information on network administration. ]
Domain Information:
a. [Domain Name]                EXAMPLE.CO.JP
g. [Organization]               Example Inc.
p. [Name Server]                ns1.example.ne.jp
p. [Name Server]                ns2.example.ne.jp
s. [Signing Key]
[State]                         Connected (2027/03/31)
[Registered Date]               2001/04/01
[Last Update]                   2026/04/01 01:05:03 (JST)`);
  assert.equal(w.registered, true);
  assert.equal(w.expires, '2027-03-31T00:00:00.000Z');
  assert.deepEqual(w.nameservers, ['ns1.example.ne.jp', 'ns2.example.ne.jp']);
  assert.deepEqual(w.statuses, ['connected']);
  const j = parseWhois(`Domain Information:
[Domain Name]                   EXAMPLE.JP
[Name Server]                   a.dns.jp
[Expires on]                    2026/12/31
[Status]                        Active`);
  assert.equal(j.expires, '2026-12-31T00:00:00.000Z');
  assert.deepEqual(j.statuses, ['active']);
  assert.equal(parseWhois('No match!!\n').registered, false);
});

test('generic gTLD whois', () => {
  const w = parseWhois(`Domain Name: EXAMPLE.IO
Registry Expiry Date: 2026-12-05T10:00:00Z
Registrar: Example Registrar, LLC
Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
Domain Status: serverHold https://icann.org/epp#serverHold
Name Server: NS1.EXAMPLE.NET
Name Server: NS2.EXAMPLE.NET
DNSSEC: unsigned`);
  assert.equal(w.expires, '2026-12-05T10:00:00.000Z');
  assert.deepEqual(w.statuses, ['clientTransferProhibited', 'serverHold']);
  assert.deepEqual(w.nameservers, ['ns1.example.net', 'ns2.example.net']);
  assert.equal(w.dnssec, false);
  assert.equal(parseWhois('Domain not found.\n>>> Last update of WHOIS database').registered, false);
});

test('RDAP parsing and status normalisation', () => {
  const r = parseRdap({ status: ['client transfer prohibited', 'redemption period'], events: [{ eventAction: 'expiration', eventDate: '2026-01-01T00:00:00Z' }],
    nameservers: [{ ldhName: 'NS1.X.COM' }], secureDNS: { delegationSigned: true },
    entities: [{ roles: ['registrar'], vcardArray: ['vcard', [['fn', {}, 'text', 'Reg Inc']]] }] });
  assert.deepEqual(r.statuses, ['clientTransferProhibited', 'redemptionPeriod']);
  assert.equal(r.registrar, 'Reg Inc'); assert.equal(r.dnssec, true); assert.deepEqual(r.nameservers, ['ns1.x.com']);
  assert.equal(normStatus('server_hold'), 'serverHold');
});

test('DNS wire format', () => {
  const q = buildQuery('example.com', 6, 0x1234);
  assert.equal((q[0] << 8) | q[1], q.length - 2);
  // Response: header(AA, NOERROR, 1 answer) + question + SOA answer with compression pointer
  const qname = [7, ...Buffer.from('example'), 3, ...Buffer.from('com'), 0];
  const rdata = [2, 110, 115, 0xc0, 12, 0xc0, 12, 0, 0, 0x30, 0x39, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1];
  const resp = new Uint8Array([0x12, 0x34, 0x84, 0x00, 0, 1, 0, 1, 0, 0, 0, 0, ...qname, 0, 6, 0, 1, 0xc0, 12, 0, 6, 0, 1, 0, 0, 0, 60, 0, rdata.length, ...rdata]);
  const r = parseResponse(resp);
  assert.equal(r.aa, true); assert.equal(r.rcode, 'NOERROR'); assert.equal(r.serial, 12345);
  assert.equal(parseResponse(new Uint8Array([0, 0, 0x80, 0x05, 0, 0, 0, 0, 0, 0, 0, 0])).rcode, 'REFUSED');
});
