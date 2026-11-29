// Minimal DNS-over-TCP client used to ask an authoritative nameserver directly (RFC 1035 §4.2.2).

const RCODES = ['NOERROR', 'FORMERR', 'SERVFAIL', 'NXDOMAIN', 'NOTIMP', 'REFUSED'];

export function buildQuery(name, qtype, id = (Math.random() * 65535) | 0) {
  const labels = name.replace(/\.$/, '').split('.');
  const q = [];
  for (const l of labels) {
    const b = new TextEncoder().encode(l);
    if (!b.length || b.length > 63) throw new Error('bad name');
    q.push(b.length, ...b);
  }
  q.push(0, qtype >> 8, qtype & 255, 0, 1);
  const msg = [id >> 8, id & 255, 0x00, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, ...q]; // RD=0: we want this server's own answer
  return new Uint8Array([msg.length >> 8, msg.length & 255, ...msg]);
}

function skipName(b, p) {
  for (let guard = 0; guard < 128; guard++) {
    if (p >= b.length) throw new Error('truncated');
    const len = b[p];
    if (len === 0) return p + 1;
    if ((len & 0xc0) === 0xc0) return p + 2;
    p += 1 + len;
  }
  throw new Error('name loop');
}

/** Parse a DNS response (without the TCP length prefix). */
export function parseResponse(b, qtype = 6) {
  if (b.length < 12) throw new Error('short response');
  const flags = (b[2] << 8) | b[3];
  const out = {
    qr: !!(flags & 0x8000),
    aa: !!(flags & 0x0400),
    rcode: RCODES[flags & 15] || String(flags & 15),
    answers: (b[6] << 8) | b[7],
    serial: null,
  };
  const qd = (b[4] << 8) | b[5];
  let p = 12;
  for (let i = 0; i < qd; i++) p = skipName(b, p) + 4;
  for (let i = 0; i < out.answers && p < b.length; i++) {
    p = skipName(b, p);
    const type = (b[p] << 8) | b[p + 1];
    const rdlen = (b[p + 8] << 8) | b[p + 9];
    const rd = p + 10;
    if (type === qtype && type === 6) {
      let q = skipName(b, rd);
      q = skipName(b, q);
      out.serial = ((b[q] << 24) >>> 0) + (b[q + 1] << 16) + (b[q + 2] << 8) + b[q + 3];
      break;
    }
    p = rd + rdlen;
  }
  return out;
}

export async function dnsTcpQuery(connect, ip, name, qtype = 6, timeoutMs = 4000) {
  let socket;
  let tid;
  const timer = new Promise((_, rej) => { tid = setTimeout(() => rej(new Error('timeout')), timeoutMs); });
  const run = async () => {
    socket = connect({ hostname: ip, port: 53 });
    socket.closed.catch(() => {});
    const w = socket.writable.getWriter();
    await w.write(buildQuery(name, qtype));
    w.releaseLock();
    const reader = socket.readable.getReader();
    let buf = new Uint8Array(0);
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      const nb = new Uint8Array(buf.length + value.length);
      nb.set(buf); nb.set(value, buf.length); buf = nb;
      if (buf.length > 65537) throw new Error('too large');
      if (buf.length >= 2 && buf.length >= 2 + ((buf[0] << 8) | buf[1])) break;
    }
    if (buf.length < 2) throw new Error('no response');
    return parseResponse(buf.subarray(2, 2 + ((buf[0] << 8) | buf[1])), qtype);
  };
  try { return await Promise.race([run(), timer]); } finally {
    clearTimeout(tid);
    try { socket && socket.close().catch(() => {}); } catch { /* ignore */ }
  }
}
