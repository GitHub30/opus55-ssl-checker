// Extract host[:port] targets from free-form user input.
//
// 1. If every comma/newline-separated item is a host or URL → use the list as-is (order preserved).
// 2. Otherwise treat the input as arbitrary text and pull hostnames out with a regex.

export const MAX_HOSTS = 50;
export const PORTS = new Set([443, 8443, 4443, 9443, 10443, 2053, 2083, 2087, 2096, 465, 636, 853, 990, 993, 995, 5061]);

// Extensions that look like TLDs but are almost always file names in pasted text.
const FILE_EXT = new Set(('html htm php asp aspx jsp js mjs cjs ts tsx jsx css scss json xml yml yaml toml ini cfg conf log txt md csv tsv ' +
  'png jpg jpeg gif svg webp avif ico bmp tif tiff mp3 mp4 mov avi webm wav pdf doc docx xls xlsx ppt pptx zip gz tgz tar rar 7z ' +
  'exe dll so bin sh bat git ps1 py rb go rs java kt swift c h cpp hpp cs vue lock map wasm crt pem key csr der cer pfx p12 env bak tmp').split(' '));

const LABEL_RE = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

function toAscii(host) {
  if (!/[^\x00-\x7f]/.test(host)) return host;
  try { return new URL(`https://${host}/`).hostname; } catch { return null; }
}

/** Normalise one candidate to "host" or "host:port"; returns null if it is not a usable target. */
export function normalizeHost(raw, { strictTld = false } = {}) {
  if (!raw) return null;
  let s = String(raw).trim().toLowerCase();
  s = s.replace(/^[<("'`[「『（【〈《]+|[>)"'`\].;:!?」』）】〉》。、]+$/g, '');
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, '');
  s = s.replace(/^[^@/\s]*@/, '');
  s = s.split(/[/?#\s]/)[0];
  let port = 443;
  const m = /^(.*):(\d{1,5})$/.exec(s);
  if (m) { s = m[1]; port = +m[2]; }
  if (port === 80) port = 443; // "http://host:80" → check the HTTPS site
  s = s.replace(/\.$/, '');
  if (s.startsWith('*.')) s = s.slice(2);
  if (!s) return null;

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
    const o = s.split('.').map(Number);
    if (o.some((x) => x > 255) || isPrivateV4(o)) return null;
  } else {
    const ascii = toAscii(s);
    if (!ascii || ascii.length > 253) return null;
    s = ascii;
    const labels = s.split('.');
    if (labels.length < 2 || !labels.every((l) => LABEL_RE.test(l))) return null;
    const tld = labels[labels.length - 1];
    if (!TLD_RE.test(tld)) return null;
    if (strictTld && FILE_EXT.has(tld)) return null;
    if (/(^|\.)(localhost|local|internal|localdomain|home\.arpa|invalid|test)$/.test(s)) return null;
  }
  if (!PORTS.has(port)) return null;
  return port === 443 ? s : `${s}:${port}`;
}

function isPrivateV4([a, b]) {
  return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 198 && (b === 18 || b === 19));
}

// In free text, hostnames are ASCII (Japanese has no spaces, so allowing \p{L} would glue kana/kanji onto domains).
// Internationalised domains are still picked up when written as a URL ("https://日本語.jp/").
const EXTRACT_RE = new RegExp([
  '(?<![\\w.\\/-])(?:https?:\\/\\/)?(?:\\*\\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})(?::\\d{1,5})?(?![\\w-]|\\.[a-z0-9])',
  'https?:\\/\\/[^\\s\\/?#:「」『』（）【】、。，]+(?::\\d{1,5})?',
  '(?<![\\w.])(?:\\d{1,3}\\.){3}\\d{1,3}(?::\\d{1,5})?(?![\\w.])',
].join('|'), 'gi');

/**
 * @returns {{hosts:string[], mode:'list'|'extract', truncated:number}}
 */
export function parseInput(text) {
  const src = String(text || '');
  const items = src.split(/[\n\r,，、;；]+/).map((x) => x.trim()).filter(Boolean);
  let hosts = [];
  let mode = 'list';
  // An item is a host only if it has no whitespace and no label mixes ASCII with non-ASCII
  // ("example.comの" is prose; "日本語.jp" is an IDN).
  const listed = items.map((x) => {
    if (/[\s。、「」『』（）【】：]/.test(x.replace(/^[「『（【]+|[」』）】]+$/g, ''))) return null;
    const hostPart = x.replace(/^[「『（【]+|[」』）】]+$/g, '').replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#:]/)[0];
    if (hostPart.split('.').some((l) => /[^\x00-\x7f]/.test(l) && /[a-z0-9]/i.test(l))) return null;
    return normalizeHost(x);
  });
  if (items.length && listed.every(Boolean)) {
    hosts = listed;
  } else {
    mode = 'extract';
    for (const m of src.matchAll(EXTRACT_RE)) {
      // Skip e-mail local parts like "foo.bar@" / "foo.bar+tag@" (the domain after @ is matched separately).
      if (/^[\w.+-]*@/.test(src.slice(m.index + m[0].length))) continue;
      const h = normalizeHost(m[0], { strictTld: !/^https?:\/\//i.test(m[0]) });
      if (h) hosts.push(h);
    }
  }
  const uniq = [...new Set(hosts)];
  return { hosts: uniq.slice(0, MAX_HOSTS), mode, truncated: Math.max(0, uniq.length - MAX_HOSTS) };
}
