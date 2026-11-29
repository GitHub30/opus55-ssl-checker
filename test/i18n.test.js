import { test } from 'node:test';
import assert from 'node:assert/strict';
import { STRINGS, LANGS } from '../site/src/i18n.js';

test('every language has every key with the same placeholders', () => {
  const ref = STRINGS.en;
  const ph = (s) => (s.match(/\{\w+\}/g) || []).sort().join();
  for (const l of LANGS) {
    const d = STRINGS[l.code];
    assert.deepEqual(Object.keys(d).sort(), Object.keys(ref).sort(), l.code);
    for (const k of Object.keys(ref)) assert.equal(ph(d[k]), ph(ref[k]), `${l.code}:${k}`);
  }
});
