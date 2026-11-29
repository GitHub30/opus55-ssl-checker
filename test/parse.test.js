import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseInput, normalizeHost } from '../site/src/parse.js';

test('newline / comma lists keep order and dedupe', () => {
  const r = parseInput('example.com\nwww.example.org, shop.example.jp\nexample.com');
  assert.equal(r.mode, 'list');
  assert.deepEqual(r.hosts, ['example.com', 'www.example.org', 'shop.example.jp']);
});

test('URLs, ports, wildcards and IDN in a list', () => {
  const r = parseInput('https://Example.com/path?x=1\nexample.net:8443\n*.example.io\n日本語.jp');
  assert.deepEqual(r.hosts, ['example.com', 'example.net:8443', 'example.io', 'xn--wgv71a119e.jp']);
});

test('free text falls back to regex extraction and skips file names', () => {
  const r = parseInput('Hi, the cert on https://api.example.com/v1 and www.example.org expired. See index.html and logo.png. Mail: admin@corp.example.co.jp');
  assert.equal(r.mode, 'extract');
  assert.deepEqual(r.hosts, ['api.example.com', 'www.example.org', 'corp.example.co.jp']);
});

test('Japanese separators', () => {
  assert.deepEqual(parseInput('a.example.com、b.example.com，c.example.com').hosts, ['a.example.com', 'b.example.com', 'c.example.com']);
});

test('rejects junk', () => {
  for (const x of ['', 'localhost', 'foo', '-a.com', 'a..com', '999.1.1.1', 'example.com:22', 'a.123']) assert.equal(normalizeHost(x), null, x);
});

test('caps at 50', () => {
  const many = Array.from({ length: 60 }, (_, i) => `h${i}.example.com`).join('\n');
  const r = parseInput(many);
  assert.equal(r.hosts.length, 50);
  assert.equal(r.truncated, 10);
});
