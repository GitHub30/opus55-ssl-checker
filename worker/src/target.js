// Validate and normalise the requested host[:port]. Keep in sync with site/js/parse.js rules.

export const ALLOWED_PORTS = new Set([443, 8443, 4443, 9443, 10443, 2053, 2083, 2087, 2096, 465, 636, 853, 990, 993, 995, 5061]);

const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

export function normalizeTarget(input) {
  if (typeof input !== 'string' || input.length > 300) return null;
  let s = input.trim().toLowerCase();
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, '');      // scheme
  s = s.replace(/^[^@/]*@/, '');                     // userinfo
  s = s.split(/[/?#]/)[0];
  let port = 443;
  const m = /^(.*):(\d{1,5})$/.exec(s);
  if (m && !m[1].includes(':')) { s = m[1]; port = +m[2]; }
  if (!ALLOWED_PORTS.has(port)) return null;
  s = s.replace(/\.$/, '');
  if (s.startsWith('*.')) s = s.slice(2);
  if (!s || s.length > 253) return null;

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
    const o = s.split('.').map(Number);
    if (o.some((x) => x > 255)) return null;
    if (isPrivateV4(o)) return null;
    return { host: s, port, isIp: true };
  }
  // Non-ASCII: let URL do IDNA → punycode.
  if (/[^\x00-\x7f]/.test(s)) {
    try { s = new URL(`https://${s}/`).hostname; } catch { return null; }
  }
  const labels = s.split('.');
  if (labels.length < 2 || !labels.every((l) => LABEL.test(l))) return null;
  if (/^\d+$/.test(labels[labels.length - 1])) return null;
  if (/(^|\.)(localhost|local|internal|localdomain|home\.arpa|invalid|test)$/.test(s)) return null;
  return { host: s, port, isIp: false };
}

function isPrivateV4([a, b]) {
  return a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19));
}
