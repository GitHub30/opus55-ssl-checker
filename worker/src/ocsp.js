import { readTLV, children, value, enc, time, oid } from './der.js';
import { bytesEqual } from './x509.js';

const SHA1_ALG = [0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00];

async function sha1(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-1', bytes));
}

export async function buildOcspRequest(leaf, issuer) {
  const nameHash = await sha1(leaf._issuerDer);
  const keyHash = await sha1(issuer._keyBytes);
  const certId = enc(0x30, [...SHA1_ALG, ...enc(0x04, nameHash), ...enc(0x04, keyHash), ...leaf._serialDer]);
  const req = enc(0x30, certId);
  const reqList = enc(0x30, req);
  const tbs = enc(0x30, reqList);
  return new Uint8Array(enc(0x30, tbs));
}

/**
 * Parse an OCSPResponse (also used for stapled responses) and return the
 * status of the certificate with the given serial.
 * @returns {{status:'good'|'revoked'|'unknown'|'error', revokedAt?:string, thisUpdate?:string, nextUpdate?:string, detail?:string}}
 */
export function parseOcspResponse(buf, leaf) {
  const top = readTLV(buf);
  const [statusTlv, rb] = children(buf, top);
  const rs = value(buf, statusTlv)[0];
  if (rs !== 0) {
    const names = { 1: 'malformedRequest', 2: 'internalError', 3: 'tryLater', 5: 'sigRequired', 6: 'unauthorized' };
    return { status: 'error', detail: `responder: ${names[rs] || rs}` };
  }
  const rbSeq = children(buf, rb)[0];
  const [typeOid, octet] = children(buf, rbSeq);
  if (oid(buf, typeOid) !== '1.3.6.1.5.5.7.48.1.1') return { status: 'error', detail: 'unsupported response type' };
  const basic = readTLV(buf, octet.valueStart, octet.end);
  const tbs = children(buf, basic)[0];
  const t = children(buf, tbs);
  let idx = t[0].tag === 0xa0 ? 1 : 0;
  idx += 2; // responderID, producedAt
  const responses = children(buf, t[idx]);
  for (const single of responses) {
    const [certId, certStatus, thisUpdate, ...rest] = children(buf, single);
    const cid = children(buf, certId);
    const serial = buf.subarray(cid[3].start, cid[3].end);
    if (leaf && !bytesEqual(serial, leaf._serialDer)) continue;
    const out = { thisUpdate: new Date(time(buf, thisUpdate)).toISOString() };
    const nu = rest.find((r) => r.tag === 0xa0);
    if (nu) out.nextUpdate = new Date(time(buf, children(buf, nu)[0])).toISOString();
    if (certStatus.tag === 0x80) return { status: 'good', ...out };
    if (certStatus.tag === 0xa1) {
      const rt = children(buf, certStatus)[0];
      return { status: 'revoked', revokedAt: new Date(time(buf, rt)).toISOString(), ...out };
    }
    return { status: 'unknown', ...out };
  }
  return { status: 'error', detail: 'certificate not found in response' };
}

export async function queryOcsp(url, leaf, issuer, timeoutMs = 6000) {
  const body = await buildOcspRequest(leaf, issuer);
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/ocsp-request', accept: 'application/ocsp-response' },
    body,
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) return { status: 'error', detail: `HTTP ${res.status}` };
  const buf = new Uint8Array(await res.arrayBuffer());
  return parseOcspResponse(buf, leaf);
}

/**
 * Cheap CRL check: search the CRL bytes for the DER-encoded serial INTEGER.
 * Serials are ≥ 64 bits of CSPRNG output, so a false positive is negligible.
 */
export async function queryCrl(url, leaf, { timeoutMs = 6000, maxBytes = 3 * 1024 * 1024 } = {}) {
  if (!/^http:\/\//i.test(url) && !/^https:\/\//i.test(url)) return { status: 'error', detail: 'unsupported CRL URL' };
  const res = await fetch(url, { signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) return { status: 'error', detail: `HTTP ${res.status}` };
  const len = +res.headers.get('content-length') || 0;
  if (len > maxBytes) { res.body?.cancel(); return { status: 'error', detail: 'CRL too large' }; }
  const buf = new Uint8Array(await res.arrayBuffer());
  if (buf.length > maxBytes) return { status: 'error', detail: 'CRL too large' };
  const needle = leaf._serialDer;
  const first = needle[0];
  outer: for (let i = 0; i <= buf.length - needle.length; i++) {
    if (buf[i] !== first) continue;
    for (let j = 1; j < needle.length; j++) if (buf[i + j] !== needle[j]) continue outer;
    return { status: 'revoked' };
  }
  return { status: 'good' };
}
