// A tiny TLS 1.2 "probe": sends a ClientHello and reads the server's plaintext
// handshake flight (ServerHello, Certificate, CertificateStatus) without ever
// completing the handshake. TLS 1.3 encrypts the certificate, so we cap the
// offered version at 1.2 on purpose.

const u16 = (n) => [(n >> 8) & 255, n & 255];
const u24 = (n) => [(n >> 16) & 255, (n >> 8) & 255, n & 255];
const ext = (type, data) => [...u16(type), ...u16(data.length), ...data];

const CIPHERS = {
  0xc02b: 'ECDHE-ECDSA-AES128-GCM-SHA256', 0xc02f: 'ECDHE-RSA-AES128-GCM-SHA256',
  0xc02c: 'ECDHE-ECDSA-AES256-GCM-SHA384', 0xc030: 'ECDHE-RSA-AES256-GCM-SHA384',
  0xcca9: 'ECDHE-ECDSA-CHACHA20-POLY1305', 0xcca8: 'ECDHE-RSA-CHACHA20-POLY1305',
  0x009e: 'DHE-RSA-AES128-GCM-SHA256', 0x009f: 'DHE-RSA-AES256-GCM-SHA384',
  0xc023: 'ECDHE-ECDSA-AES128-SHA256', 0xc027: 'ECDHE-RSA-AES128-SHA256',
  0xc009: 'ECDHE-ECDSA-AES128-SHA', 0xc013: 'ECDHE-RSA-AES128-SHA',
  0xc00a: 'ECDHE-ECDSA-AES256-SHA', 0xc014: 'ECDHE-RSA-AES256-SHA',
  0x009c: 'AES128-GCM-SHA256', 0x009d: 'AES256-GCM-SHA384',
  0x003c: 'AES128-SHA256', 0x002f: 'AES128-SHA', 0x0035: 'AES256-SHA', 0x000a: 'DES-CBC3-SHA',
};

const ALERTS = {
  0: 'close_notify', 10: 'unexpected_message', 20: 'bad_record_mac', 40: 'handshake_failure',
  42: 'bad_certificate', 47: 'illegal_parameter', 48: 'unknown_ca', 50: 'decode_error',
  70: 'protocol_version', 71: 'insufficient_security', 80: 'internal_error', 86: 'inappropriate_fallback',
  90: 'user_canceled', 109: 'missing_extension', 110: 'unsupported_extension', 112: 'unrecognized_name',
  120: 'no_application_protocol',
};

export class TlsProbeError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

export function buildClientHello(sni) {
  const random = crypto.getRandomValues(new Uint8Array(32));
  const suites = Object.keys(CIPHERS).map(Number).flatMap(u16);
  const exts = [];
  if (sni) {
    const name = Array.from(new TextEncoder().encode(sni));
    const entry = [0, ...u16(name.length), ...name];
    exts.push(...ext(0, [...u16(entry.length), ...entry]));
  }
  exts.push(...ext(5, [1, 0, 0, 0, 0])); // status_request (OCSP stapling)
  const groups = [0x001d, 0x0017, 0x0018, 0x0019].flatMap(u16);
  exts.push(...ext(10, [...u16(groups.length), ...groups]));
  exts.push(...ext(11, [1, 0]));
  const sigs = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201].flatMap(u16);
  exts.push(...ext(13, [...u16(sigs.length), ...sigs]));
  exts.push(...ext(16, [0, 9, 8, ...new TextEncoder().encode('http/1.1')])); // ALPN
  exts.push(...ext(18, []));       // signed_certificate_timestamp
  exts.push(...ext(23, []));       // extended_master_secret
  exts.push(...ext(0xff01, [0]));  // renegotiation_info
  const body = [3, 3, ...random, 0, ...u16(suites.length), ...suites, 1, 0, ...u16(exts.length), ...exts];
  const hs = [1, ...u24(body.length), ...body];
  return new Uint8Array([0x16, 3, 1, ...u16(hs.length), ...hs]);
}

/** Incremental parser for the server's first flight. Exported for tests. */
export class FlightParser {
  constructor() {
    this.rec = new Uint8Array(0);
    this.hs = new Uint8Array(0);
    this.result = { version: null, cipher: null, secureRenegotiation: false, sct: false, certs: [], staple: null };
    this.done = false;
  }
  static concat(a, b) { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; }

  push(chunk) {
    this.rec = FlightParser.concat(this.rec, chunk);
    while (!this.done && this.rec.length >= 5) {
      const type = this.rec[0];
      const len = (this.rec[3] << 8) | this.rec[4];
      if (type < 20 || type > 24 || this.rec[1] !== 3) throw new TlsProbeError('not_tls', 'Server response is not TLS (plain HTTP port?)');
      if (this.rec.length < 5 + len) break;
      const payload = this.rec.subarray(5, 5 + len);
      this.rec = this.rec.subarray(5 + len);
      if (type === 21) {
        const desc = payload[1];
        throw new TlsProbeError(`alert_${ALERTS[desc] || desc}`, `TLS alert: ${ALERTS[desc] || desc}`);
      }
      if (type === 22) {
        this.hs = FlightParser.concat(this.hs, payload);
        this.parseHandshake();
      }
    }
    return this.done;
  }

  parseHandshake() {
    while (!this.done && this.hs.length >= 4) {
      const t = this.hs[0];
      const len = (this.hs[1] << 16) | (this.hs[2] << 8) | this.hs[3];
      if (this.hs.length < 4 + len) return;
      const m = this.hs.subarray(4, 4 + len);
      this.hs = this.hs.subarray(4 + len);
      if (t === 2) this.serverHello(m);
      else if (t === 11) this.certificate(m);
      else if (t === 22 && m[0] === 1) {
        const l = (m[1] << 16) | (m[2] << 8) | m[3];
        this.result.staple = m.slice(4, 4 + l);
      } else if (t === 14) this.done = true; // ServerHelloDone
    }
  }

  serverHello(m) {
    const v = (m[0] << 8) | m[1];
    let p = 2 + 32;
    p += 1 + m[p];
    const cs = (m[p] << 8) | m[p + 1];
    p += 3;
    this.result.version = { 0x0303: 'TLS 1.2', 0x0302: 'TLS 1.1', 0x0301: 'TLS 1.0', 0x0300: 'SSL 3.0' }[v] || `0x${v.toString(16)}`;
    this.result.cipher = CIPHERS[cs] || `0x${cs.toString(16).padStart(4, '0')}`;
    if (p + 2 <= m.length) {
      const end = Math.min(m.length, p + 2 + ((m[p] << 8) | m[p + 1]));
      p += 2;
      while (p + 4 <= end) {
        const et = (m[p] << 8) | m[p + 1];
        const el = (m[p + 2] << 8) | m[p + 3];
        if (et === 0xff01) this.result.secureRenegotiation = true;
        if (et === 18 && el > 0) this.result.sct = true;
        p += 4 + el;
      }
    }
  }

  certificate(m) {
    const total = (m[0] << 16) | (m[1] << 8) | m[2];
    let p = 3;
    const end = Math.min(m.length, 3 + total);
    while (p + 3 <= end) {
      const l = (m[p] << 16) | (m[p + 1] << 8) | m[p + 2];
      p += 3;
      if (p + l > end) break;
      this.result.certs.push(m.slice(p, p + l));
      p += l;
    }
  }
}

/**
 * @param {Function} connect  cloudflare:sockets connect (injected for testability)
 */
export async function probeTls(connect, host, port, { sni = host, timeoutMs = 8000, maxBytes = 256 * 1024 } = {}) {
  let socket;
  const timer = new Promise((_, rej) => setTimeout(() => rej(new TlsProbeError('timeout', `Connection to port ${port} timed out`)), timeoutMs));
  const run = async () => {
    try {
      socket = connect({ hostname: host, port }, { secureTransport: 'off', allowHalfOpen: false });
      await socket.opened;
    } catch (e) {
      throw classifyConnectError(e, port);
    }
    const writer = socket.writable.getWriter();
    await writer.write(buildClientHello(sni));
    writer.releaseLock();
    const reader = socket.readable.getReader();
    const parser = new FlightParser();
    let total = 0;
    for (;;) {
      const { value, done } = await reader.read();
      if (done) {
        if (parser.result.certs.length) break;
        throw new TlsProbeError('closed', 'Server closed the connection during the TLS handshake');
      }
      total += value.length;
      if (total > maxBytes) throw new TlsProbeError('too_large', 'Handshake too large');
      if (parser.push(value)) break;
    }
    return parser.result;
  };
  try {
    return await Promise.race([run(), timer]);
  } finally {
    try { socket && socket.close(); } catch { /* ignore */ }
  }
}

export function classifyConnectError(e, port) {
  const msg = String(e && e.message || e);
  if (/cloudflare/i.test(msg) || /proxy request failed/i.test(msg)) return new TlsProbeError('cf_blocked', msg);
  if (/refused/i.test(msg)) return new TlsProbeError('refused', `Connection to port ${port} refused`);
  if (/timed? ?out/i.test(msg)) return new TlsProbeError('timeout', `Connection to port ${port} timed out`);
  if (/resolve|dns|not found|no such host/i.test(msg)) return new TlsProbeError('dns', 'Name resolution failed');
  return new TlsProbeError('connect', msg);
}
