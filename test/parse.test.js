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

test('Japanese prose around domains', () => {
  assert.deepEqual(parseInput('「example.com」を確認').hosts, ['example.com']);
  assert.deepEqual(parseInput('下記の件 example.comの証明書が切れています').hosts, ['example.com']);
  assert.deepEqual(parseInput('example.co.jpとwww.example.jpの証明書').hosts, ['example.co.jp', 'www.example.jp']);
  assert.deepEqual(parseInput('https://日本語.jp/path を開けない').hosts, ['xn--wgv71a119e.jp']);
});

test('tricky extraction', () => {
  assert.deepEqual(parseInput('git@github.com:org/repo.git').hosts, ['github.com']);
  assert.deepEqual(parseInput('mail foo.bar+tag@example.com now').hosts, ['example.com']);
  assert.deepEqual(parseInput('see 203.0.113.5 and http://example.com:80/').hosts, ['203.0.113.5', 'example.com']);
  assert.deepEqual(parseInput('a.example.com\nfoo.local').hosts, ['a.example.com']);
});
