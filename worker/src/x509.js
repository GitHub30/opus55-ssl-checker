import { readTLV, children, value, whole, oid, str, hex, time, DerError } from './der.js';

const NAME_OIDS = {
  '2.5.4.3': 'CN', '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.7': 'L', '2.5.4.8': 'ST',
  '2.5.4.6': 'C', '2.5.4.5': 'serialNumber', '1.2.840.113549.1.9.1': 'emailAddress',
  '2.5.4.15': 'businessCategory', '1.3.6.1.4.1.311.60.2.1.3': 'jurisdictionC',
};

const SIG_OIDS = {
  '1.2.840.113549.1.1.5': 'SHA1-RSA', '1.2.840.113549.1.1.11': 'SHA256-RSA',
  '1.2.840.113549.1.1.12': 'SHA384-RSA', '1.2.840.113549.1.1.13': 'SHA512-RSA',
  '1.2.840.113549.1.1.10': 'RSA-PSS', '1.2.840.113549.1.1.4': 'MD5-RSA',
  '1.2.840.10045.4.3.2': 'ECDSA-SHA256', '1.2.840.10045.4.3.3': 'ECDSA-SHA384',
  '1.2.840.10045.4.3.4': 'ECDSA-SHA512', '1.2.840.10045.4.1': 'ECDSA-SHA1',
  '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448',
};

const CURVES = {
  '1.2.840.10045.3.1.7': ['P-256', 256], '1.3.132.0.34': ['P-384', 384], '1.3.132.0.35': ['P-521', 521],
};

const POLICY_TYPES = {
  '2.23.140.1.1': 'EV', '2.23.140.1.2.1': 'DV', '2.23.140.1.2.2': 'OV', '2.23.140.1.2.3': 'IV',
};

function parseName(buf, tlv) {
  const out = {};
  for (const set of children(buf, tlv)) {
    for (const atv of children(buf, set)) {
      const [t, v] = children(buf, atv);
      if (!t || !v) continue;
      const key = NAME_OIDS[oid(buf, t)];
      if (!key) continue;
      const s = str(buf, v);
      out[key] = out[key] ? `${out[key]}, ${s}` : s;
    }
  }
  return out;
}

function nameString(n) {
  return ['CN', 'OU', 'O', 'L', 'ST', 'C'].filter((k) => n[k]).map((k) => `${k}=${n[k]}`).join(', ');
}

function generalNames(buf, seq) {
  const dns = [], ips = [], uris = [];
  for (const gn of children(buf, seq)) {
    if (gn.tag === 0x82) dns.push(str(buf, gn));
    else if (gn.tag === 0x86) uris.push(str(buf, gn));
    else if (gn.tag === 0x87) {
      const b = value(buf, gn);
      if (b.length === 4) ips.push(Array.from(b).join('.'));
      else if (b.length === 16) {
        const parts = [];
        for (let i = 0; i < 16; i += 2) parts.push(((b[i] << 8) | b[i + 1]).toString(16));
        ips.push(parts.join(':').replace(/(^|:)0(:0)+(:|$)/, '::'));
      }
    }
  }
  return { dns, ips, uris };
}

function parseSpki(buf, spki) {
  const [alg, bits] = children(buf, spki);
  const [algOid, params] = children(buf, alg);
  const a = oid(buf, algOid);
  const keyBytes = value(buf, bits).subarray(1); // drop unused-bits byte
  if (a === '1.2.840.113549.1.1.1') {
    const rsa = readTLV(keyBytes);
    const [mod] = children(keyBytes, rsa);
    let m = value(keyBytes, mod);
    let i = 0;
    while (i < m.length && m[i] === 0) i++;
    m = m.subarray(i);
    const bitsLen = m.length ? (m.length - 1) * 8 + (32 - Math.clz32(m[0])) : 0;
    return { type: 'RSA', bits: bitsLen, keyBytes };
  }
  if (a === '1.2.840.10045.2.1') {
    const c = params && params.tag === 0x06 ? CURVES[oid(buf, params)] : null;
    return { type: 'EC', curve: c ? c[0] : 'unknown', bits: c ? c[1] : 0, keyBytes };
  }
  if (a === '1.3.101.112') return { type: 'Ed25519', bits: 256, keyBytes };
  if (a === '1.3.101.113') return { type: 'Ed448', bits: 456, keyBytes };
  return { type: a, bits: 0, keyBytes };
}

/**
 * Parse a DER certificate.
 * Returns plain data plus a few non-serialisable helpers prefixed with `_`.
 */
export function parseCertificate(der) {
  const buf = der instanceof Uint8Array ? der : new Uint8Array(der);
  const cert = readTLV(buf);
  if (cert.tag !== 0x30) throw new DerError('not a certificate');
  const [tbs, sigAlg] = children(buf, cert);
  const f = children(buf, tbs);
  let i = 0;
  let version = 1;
  if (f[0].tag === 0xa0) { version = value(buf, children(buf, f[0])[0])[0] + 1; i++; }
  const serialTlv = f[i++];
  i++; // inner signature alg
  const issuerTlv = f[i++];
  const validity = f[i++];
  const subjectTlv = f[i++];
  const spkiTlv = f[i++];
  let extTlv = null;
  for (; i < f.length; i++) if (f[i].tag === 0xa3) extTlv = children(buf, f[i])[0];

  const [nb, na] = children(buf, validity);
  const subject = parseName(buf, subjectTlv);
  const issuer = parseName(buf, issuerTlv);
  const key = parseSpki(buf, spkiTlv);
  let serialBytes = value(buf, serialTlv);

  const out = {
    version,
    subject,
    issuer,
    subjectString: nameString(subject),
    issuerString: nameString(issuer),
    serial: hex(serialBytes.length > 1 && serialBytes[0] === 0 ? serialBytes.subarray(1) : serialBytes),
    notBefore: new Date(time(buf, nb)).toISOString(),
    notAfter: new Date(time(buf, na)).toISOString(),
    sigAlg: SIG_OIDS[oid(buf, children(buf, sigAlg)[0])] || oid(buf, children(buf, sigAlg)[0]),
    keyType: key.type === 'EC' ? `EC ${key.curve}` : key.type,
    keyBits: key.bits,
    sans: [],
    ipSans: [],
    isCA: false,
    ocsp: [],
    caIssuers: [],
    crl: [],
    policy: null,
    sctCount: 0,
    selfIssued: false,
    _issuerDer: whole(buf, issuerTlv),
    _subjectDer: whole(buf, subjectTlv),
    _serialDer: whole(buf, serialTlv),
    _keyBytes: key.keyBytes,
    _der: buf,
  };
  out.selfIssued = bytesEqual(out._issuerDer, out._subjectDer);

  if (extTlv) {
    for (const ext of children(buf, extTlv)) {
      const parts = children(buf, ext);
      const id = oid(buf, parts[0]);
      const octet = parts[parts.length - 1];
      try {
        const inner = readTLV(buf, octet.valueStart, octet.end);
        switch (id) {
          case '2.5.29.17': { const g = generalNames(buf, inner); out.sans = g.dns; out.ipSans = g.ips; break; }
          case '2.5.29.19': {
            const c = children(buf, inner);
            out.isCA = !!(c[0] && c[0].tag === 0x01 && value(buf, c[0])[0]);
            break;
          }
          case '1.3.6.1.5.5.7.1.1':
            for (const ad of children(buf, inner)) {
              const [m, loc] = children(buf, ad);
              if (loc.tag !== 0x86) continue;
              const u = str(buf, loc);
              const mo = oid(buf, m);
              if (mo === '1.3.6.1.5.5.7.48.1') out.ocsp.push(u);
              else if (mo === '1.3.6.1.5.5.7.48.2') out.caIssuers.push(u);
            }
            break;
          case '2.5.29.31':
            for (const dp of children(buf, inner)) {
              for (const d of children(buf, dp)) {
                if (d.tag !== 0xa0) continue;
                for (const fn of children(buf, d)) if (fn.tag === 0xa0) out.crl.push(...generalNames(buf, fn).uris);
              }
            }
            break;
          case '2.5.29.32':
            for (const pi of children(buf, inner)) {
              const p = POLICY_TYPES[oid(buf, children(buf, pi)[0])];
              if (p && (!out.policy || p === 'EV')) out.policy = p;
            }
            break;
          case '1.3.6.1.4.1.11129.2.4.2': {
            // OCTET STRING containing the TLS-encoded SCT list
            const v = value(buf, inner);
            let p = 2;
            while (p + 2 <= v.length) { const l = (v[p] << 8) | v[p + 1]; p += 2 + l; out.sctCount++; }
            break;
          }
        }
      } catch { /* ignore malformed extension */ }
    }
  }
  return out;
}

export function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** RFC 6125-ish matching used by browsers: SAN only, single left-most wildcard label. */
export function hostMatches(cert, host) {
  const h = host.toLowerCase().replace(/\.$/, '');
  if (/^\d+\.\d+\.\d+\.\d+$/.test(h) || h.includes(':')) return cert.ipSans.includes(h);
  return cert.sans.some((san) => {
    const s = san.toLowerCase().replace(/\.$/, '');
    if (s === h) return true;
    if (s.startsWith('*.')) {
      const rest = s.slice(2);
      const dot = h.indexOf('.');
      return dot > 0 && h.slice(dot + 1) === rest && rest.includes('.');
    }
    return false;
  });
}

export async function fingerprints(cert) {
  const [s1, s256] = await Promise.all([
    crypto.subtle.digest('SHA-1', cert._der),
    crypto.subtle.digest('SHA-256', cert._der),
  ]);
  return { sha1: hex(new Uint8Array(s1)), sha256: hex(new Uint8Array(s256)) };
}

/** Strip private helpers for JSON output. */
export function publicCert(c) {
  const o = {};
  for (const [k, v] of Object.entries(c)) if (!k.startsWith('_')) o[k] = v;
  return o;
}
