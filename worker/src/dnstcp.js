// Minimal DNS-over-TCP client used to ask an authoritative nameserver directly (RFC 1035 §4.2.2).

const RCODES = ['NOERROR', 'FORMERR', 'SERVFAIL', 'NXDOMAIN', 'NOTIMP', 'REFUSED'];

export function buildQuery(name, qtype, id = (Math.random() * 65535) | 0, rd = false) {
  const labels = name.replace(/\.$/, '').split('.');
  const q = [];
  for (const l of labels) {
    const b = new TextEncoder().encode(l);
    if (!b.length || b.length > 63) throw new Error('bad name');
    q.push(b.length, ...b);
  }
  q.push(0, qtype >> 8, qtype & 255, 0, 1);
  // RD=0 asks an authoritative server for its own answer; RD=1 is for a recursive resolver.
  const msg = [id >> 8, id & 255, rd ? 0x01 : 0x00, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, ...q];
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

function readName(b, p) {
  const labels = [];
  for (let guard = 0; guard < 64; guard++) {
    if (p >= b.length) throw new Error('truncated');
    const len = b[p];
    if (len === 0) return labels.join('.');
    if ((len & 0xc0) === 0xc0) { p = ((len & 0x3f) << 8) | b[p + 1]; continue; }
    labels.push(new TextDecoder().decode(b.subarray(p + 1, p + 1 + len)));
    p += 1 + len;
  }
  throw new Error('name loop');
}

/** Parse a recursive answer: rcode + answer RRs (TXT joined from its character-strings, CNAME as a name). */
export function parseAnswers(b) {
  if (b.length < 12) throw new Error('short response');
  const id = (b[0] << 8) | b[1];
  const flags = (b[2] << 8) | b[3];
  const out = { id, rcode: RCODES[flags & 15] || String(flags & 15), tc: !!(flags & 0x0200), answers: [] };
  const qd = (b[4] << 8) | b[5];
  const an = (b[6] << 8) | b[7];
  let p = 12;
  for (let i = 0; i < qd; i++) p = skipName(b, p) + 4;
  for (let i = 0; i < an && p < b.length; i++) {
    p = skipName(b, p);
    const type = (b[p] << 8) | b[p + 1];
    const rdlen = (b[p + 8] << 8) | b[p + 9];
    const rd = p + 10;
    if (rd + rdlen > b.length) throw new Error('truncated');
    if (type === 16) {
      let q = rd;
      const parts = [];
      while (q < rd + rdlen) { const l = b[q]; parts.push(b.subarray(q + 1, q + 1 + l)); q += 1 + l; }
      const total = new Uint8Array(parts.reduce((n, x) => n + x.length, 0));
      let o = 0;
      for (const x of parts) { total.set(x, o); o += x.length; }
      out.answers.push({ type, data: new TextDecoder('utf-8', { fatal: false }).decode(total) });
    } else if (type === 5) out.answers.push({ type, data: readName(b, rd) });
    p = rd + rdlen;
  }
  return out;
}

/**
 * Send many queries over ONE TCP connection to a recursive resolver (pipelined, matched by ID).
 * One subrequest instead of one per query. Resolves to Map<index, {rcode, answers}|{error}>.
 */
export async function dnsTcpBatch(connect, server, queries, timeoutMs = 6000) {
  const results = new Map();
  let socket;
  let tid;
  const timer = new Promise((_, rej) => { tid = setTimeout(() => rej(new Error('timeout')), timeoutMs); });
  const base = (Math.random() * 30000) | 0;
  const run = async () => {
    socket = connect({ hostname: server, port: 53 });
    socket.closed.catch(() => {});
    const msgs = queries.map((q, i) => buildQuery(q.name, q.type, (base + i) & 0xffff, true));
    const all = new Uint8Array(msgs.reduce((n, m) => n + m.length, 0));
    let o = 0;
    for (const m of msgs) { all.set(m, o); o += m.length; }
    const w = socket.writable.getWriter();
    await w.write(all);
    w.releaseLock();
    const reader = socket.readable.getReader();
    let buf = new Uint8Array(0);
    let total = 0;
    while (results.size < queries.length) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > 512 * 1024) throw new Error('too large');
      const nb = new Uint8Array(buf.length + value.length);
      nb.set(buf); nb.set(value, buf.length); buf = nb;
      while (buf.length >= 2 && buf.length >= 2 + ((buf[0] << 8) | buf[1])) {
        const len = (buf[0] << 8) | buf[1];
        const msg = buf.subarray(2, 2 + len);
        buf = buf.slice(2 + len);
        try {
          const r = parseAnswers(msg);
          const idx = (r.id - base + 0x10000) & 0xffff;
          if (idx < queries.length && !results.has(idx)) results.set(idx, r);
        } catch { /* skip malformed message */ }
      }
    }
    return results;
  };
  try { return await Promise.race([run(), timer]); } catch { return results; } finally {
    clearTimeout(tid);
    try { socket && socket.close().catch(() => {}); } catch { /* ignore */ }
  }
}
