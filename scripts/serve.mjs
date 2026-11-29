// Tiny static server that mimics GitHub Pages' sub-path: http://localhost:PORT/opus55-ssl-checker/
import { createServer } from 'node:http';
import { gzipSync } from 'node:zlib';
import { readFile, stat } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';

const PORT = +process.env.PORT || 4173;
const BASE = '/opus55-ssl-checker/';
const DIST = new URL('../dist/', import.meta.url).pathname;
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.webmanifest': 'application/manifest+json', '.svg': 'image/svg+xml', '.png': 'image/png', '.txt': 'text/plain; charset=utf-8', '.xml': 'application/xml' };

createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/' ) { res.writeHead(302, { location: BASE }); return res.end(); }
  if (!url.pathname.startsWith(BASE)) { res.writeHead(404); return res.end(); } // like github.io root without a user site
  let p = normalize(join(DIST, decodeURIComponent(url.pathname.slice(BASE.length))));
  if (!p.startsWith(DIST)) { res.writeHead(403); return res.end(); }
  try {
    if ((await stat(p)).isDirectory()) p = join(p, 'index.html');
    let body = await readFile(p);
    const h = { 'content-type': TYPES[extname(p)] || 'application/octet-stream', 'cache-control': 'max-age=600' };
    if (/gzip/.test(req.headers['accept-encoding'] || '') && !/\.png$/.test(p)) { body = gzipSync(body); h['content-encoding'] = 'gzip'; }
    res.writeHead(200, h);
    res.end(body);
  } catch {
    res.writeHead(404, { 'content-type': 'text/html' });
    res.end(await readFile(join(DIST, '404.html')).catch(() => 'Not found'));
  }
}).listen(PORT, () => console.log(`http://localhost:${PORT}${BASE}`));
