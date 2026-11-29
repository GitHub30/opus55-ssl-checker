import { readTLV, children, value, enc, time, oid } from './der.js';
import { bytesEqual } from './x509.js';

const SHA1_ALG = [0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00];
const CLOCK_SKEW = 5 * 60 * 1000;

async function sha1(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-1', bytes));
}

/** Only plain http(s) URLs on default ports are ever fetched (no userinfo, no custom ports). */
export function safeFetchUrl(u) {
  try {
    const url = new URL(u);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    if (url.port || url.username || url.password) return null;
    if (/^\d+\.\d+\.\d+\.\d+$/.test(url.hostname) || url.hostname.startsWith('[')) return null;
    return url.toString();
  } catch { return null; }
}

/** Read a response body with a hard byte cap (never buffers more than `max`). */
export async function readCapped(res, max) {
  const len = +res.headers.get('content-length') || 0;
  if (len > max) { res.body?.cancel().catch(() => {}); throw new Error('response too large'); }
  if (!res.body) return new Uint8Array(0);
  const reader = res.body.getReader();
  const parts = [];
  let total = 0;
  for (;;) {
    const { value: v, done } = await reader.read();
    if (done) break;
    total += v.length;
    if (total > max) { reader.cancel().catch(() => {}); throw new Error('response too large'); }
    parts.push(v);
  }
  const out = new Uint8Array(total);
  let p = 0;
  for (const x of parts) { out.set(x, p); p += x.length; }
  return out;
}

export async function certIdHashes(leaf, issuer) {
  return { nameHash: await sha1(leaf._issuerDer), keyHash: await sha1(issuer._keyBytes) };
}

export async function buildOcspRequest(leaf, issuer) {
  const { nameHash, keyHash } = await certIdHashes(leaf, issuer);
  const certId = enc(0x30, [...SHA1_ALG, ...enc(0x04, nameHash), ...enc(0x04, keyHash), ...leaf._serialDer]);
  return new Uint8Array(enc(0x30, enc(0x30, enc(0x30, enc(0x30, certId)))));
}

/**
 * Parse an OCSPResponse (also used for stapled responses).
 * The SingleResponse must match serial AND (when `hashes` given and the CertID uses SHA-1) issuer name/key hash,
 * and must be fresh. The responder signature is not verified, so callers only use responses from
 * CA-designated URLs of a certificate that a strict TLS client already trusts.
 */
export function parseOcspResponse(buf, leaf, hashes, now = Date.now()) {
  const top = readTLV(buf);
  const [statusTlv, rb] = children(buf, top);
  const rs = value(buf, statusTlv)[0];
  if (rs !== 0) {
    const names = { 1: 'malformedRequest', 2: 'internalError', 3: 'tryLater', 5: 'sigRequired', 6: 'unauthorized' };
    return { status: 'error', detail: `responder: ${names[rs] || 'error'}` };
  }
  const rbSeq = children(buf, rb)[0];
  const [typeOid, octet] = children(buf, rbSeq);
  if (oid(buf, typeOid) !== '1.3.6.1.5.5.7.48.1.1') return { status: 'error', detail: 'unsupported response type' };
  const basic = readTLV(buf, octet.valueStart, octet.end);
  const tbs = children(buf, basic)[0];
  const t = children(buf, tbs);
  let idx = t[0].tag === 0xa0 ? 1 : 0;
  idx += 2; // responderID, producedAt
  for (const single of children(buf, t[idx])) {
    const [certId, certStatus, thisUpdate, ...rest] = children(buf, single);
    const cid = children(buf, certId);
    const serial = buf.subarray(cid[3].start, cid[3].end);
    if (!bytesEqual(serial, leaf._serialDer)) continue;
    if (hashes && oid(buf, children(buf, cid[0])[0]) === '1.3.14.3.2.26') {
      if (!bytesEqual(value(buf, cid[1]), hashes.nameHash) || !bytesEqual(value(buf, cid[2]), hashes.keyHash)) continue;
    }
    const tu = time(buf, thisUpdate);
    const out = { thisUpdate: new Date(tu).toISOString() };
    const nuTlv = rest.find((r) => r.tag === 0xa0);
    const nu = nuTlv ? time(buf, children(buf, nuTlv)[0]) : null;
    if (nu) out.nextUpdate = new Date(nu).toISOString();
    if (tu > now + CLOCK_SKEW) return { status: 'error', detail: 'response not yet valid', ...out };
    if (nu ? nu < now - CLOCK_SKEW : tu < now - 7 * 86400000) return { status: 'error', detail: 'stale response', ...out };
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
  const safe = safeFetchUrl(url);
  if (!safe) return { status: 'error', detail: 'unsupported URL' };
  const body = await buildOcspRequest(leaf, issuer);
  const res = await fetch(safe, {
    method: 'POST',
    headers: { 'content-type': 'application/ocsp-request', accept: 'application/ocsp-response' },
    body,
    redirect: 'manual',
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) { res.body?.cancel().catch(() => {}); return { status: 'error', detail: 'responder unavailable' }; }
  const buf = await readCapped(res, 64 * 1024);
  return parseOcspResponse(buf, leaf, await certIdHashes(leaf, issuer));
}

/**
 * Parse a CRL properly: issuer must match the leaf's issuer, it must be current,
 * and only revokedCertificates entries are compared.
 */
export function crlStatus(buf, leaf, now = Date.now()) {
  const top = readTLV(buf);
  if (top.tag !== 0x30) return { status: 'error', detail: 'not a CRL' };
  const tbs = children(buf, top)[0];
  if (!tbs || tbs.tag !== 0x30) return { status: 'error', detail: 'not a CRL' };
  const f = children(buf, tbs);
  let i = f[0] && f[0].tag === 0x02 ? 1 : 0; // version
  i++; // signature alg
  const issuer = f[i++];
  if (!issuer || !bytesEqual(buf.subarray(issuer.start, issuer.end), leaf._issuerDer)) return { status: 'error', detail: 'CRL issuer mismatch' };
  const thisUpdate = time(buf, f[i++]);
  let nextUpdate = null;
  if (f[i] && (f[i].tag === 0x17 || f[i].tag === 0x18)) nextUpdate = time(buf, f[i++]);
  if (thisUpdate > now + CLOCK_SKEW || (nextUpdate && nextUpdate < now - CLOCK_SKEW)) return { status: 'error', detail: 'stale CRL' };
  const list = f[i] && f[i].tag === 0x30 ? f[i] : null;
  if (list) {
    let p = list.valueStart;
    while (p < list.end) {
      const entry = readTLV(buf, p, list.end);
      const serial = readTLV(buf, entry.valueStart, entry.end);
      if (bytesEqual(buf.subarray(serial.start, serial.end), leaf._serialDer)) return { status: 'revoked' };
      p = entry.end;
    }
  }
  return { status: 'good', thisUpdate: new Date(thisUpdate).toISOString() };
}

export async function queryCrl(url, leaf, { timeoutMs = 6000, maxBytes = 3 * 1024 * 1024 } = {}) {
  const safe = safeFetchUrl(url);
  if (!safe) return { status: 'error', detail: 'unsupported URL' };
  const res = await fetch(safe, { redirect: 'manual', signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) { res.body?.cancel().catch(() => {}); return { status: 'error', detail: 'CRL unavailable' }; }
  const buf = await readCapped(res, maxBytes);
  try { return crlStatus(buf, leaf); } catch { return { status: 'error', detail: 'unparseable CRL' }; }
}
