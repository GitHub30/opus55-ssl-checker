// Minimal, defensive DER (ASN.1) reader. Throws on malformed input; never reads out of bounds.

export class DerError extends Error {}

/**
 * Read one TLV at `pos` inside `buf` (bounded by `end`).
 * @returns {{tag:number, cls:number, constructed:boolean, num:number, start:number, hdrLen:number, len:number, valueStart:number, end:number}}
 */
export function readTLV(buf, pos = 0, end = buf.length) {
  if (pos + 2 > end) throw new DerError('truncated header');
  const start = pos;
  const tag = buf[pos++];
  if ((tag & 0x1f) === 0x1f) throw new DerError('high tag numbers unsupported');
  let len = buf[pos++];
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new DerError('bad length');
    if (pos + n > end) throw new DerError('truncated length');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[pos++];
  }
  if (pos + len > end) throw new DerError('truncated value');
  return {
    tag,
    cls: tag >> 6,
    constructed: (tag & 0x20) !== 0,
    num: tag & 0x1f,
    start,
    hdrLen: pos - start,
    len,
    valueStart: pos,
    end: pos + len,
  };
}

/** All child TLVs of a constructed TLV. */
export function children(buf, tlv) {
  const out = [];
  let p = tlv.valueStart;
  while (p < tlv.end) {
    const c = readTLV(buf, p, tlv.end);
    out.push(c);
    p = c.end;
  }
  return out;
}

export const value = (buf, tlv) => buf.subarray(tlv.valueStart, tlv.end);
export const whole = (buf, tlv) => buf.subarray(tlv.start, tlv.end);

export function oid(buf, tlv) {
  const b = value(buf, tlv);
  if (!b.length) throw new DerError('empty oid');
  const parts = [];
  let v = 0;
  for (let i = 0; i < b.length; i++) {
    v = v * 128 + (b[i] & 0x7f);
    if (!(b[i] & 0x80)) {
      if (!parts.length) {
        const first = v < 80 ? Math.floor(v / 40) : 2;
        parts.push(first, v - first * 40);
      } else parts.push(v);
      v = 0;
    }
  }
  return parts.join('.');
}

const td = new TextDecoder('utf-8', { fatal: false });
const latin1 = new TextDecoder('latin1');

export function str(buf, tlv) {
  const b = value(buf, tlv);
  switch (tlv.tag) {
    case 0x1e: { // BMPString (UTF-16BE)
      let s = '';
      for (let i = 0; i + 1 < b.length; i += 2) s += String.fromCharCode((b[i] << 8) | b[i + 1]);
      return s;
    }
    case 0x14: // T61String – treat as latin1
      return latin1.decode(b);
    default:
      return td.decode(b);
  }
}

export function hex(bytes, sep = '') {
  return Array.from(bytes, (x) => x.toString(16).padStart(2, '0')).join(sep).toUpperCase();
}

export function time(buf, tlv) {
  const s = latin1.decode(value(buf, tlv));
  let m;
  if (tlv.tag === 0x17) {
    m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/.exec(s);
    if (!m) throw new DerError('bad UTCTime');
    const yy = +m[1];
    return Date.UTC(yy >= 50 ? 1900 + yy : 2000 + yy, +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0));
  }
  if (tlv.tag === 0x18) {
    m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.\d+)?Z$/.exec(s);
    if (!m) throw new DerError('bad GeneralizedTime');
    return Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0));
  }
  throw new DerError('not a time');
}

// ---- DER encoding helpers (used for the OCSP request) ----
export function encLen(n) {
  if (n < 0x80) return [n];
  const out = [];
  while (n > 0) { out.unshift(n & 0xff); n = Math.floor(n / 256); }
  return [0x80 | out.length, ...out];
}
export function enc(tag, content) {
  const c = content instanceof Uint8Array ? Array.from(content) : content;
  return [tag, ...encLen(c.length), ...c];
}
