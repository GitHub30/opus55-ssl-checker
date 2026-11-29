// Offline-capable app shell. API calls are never cached.
const VERSION = '__VERSION__';
const CACHE = `sslchk-${VERSION}`;
const LANG_DIRS = __LANG_DIRS__; // e.g. ["en/","zh/","ko/","vi/"]
const SHELL = ['./', './en/', './__APPJS__', './manifest.webmanifest', './en/manifest.webmanifest', './icons/icon.svg', './icons/icon-192.png', './icons/icon-512.png'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL.map((u) => new Request(u, { cache: 'reload' })))).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys()
    .then((keys) => Promise.all(keys.filter((k) => k.startsWith('sslchk-') && k !== CACHE).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== location.origin) return; // API & third parties: straight to network

  if (req.mode === 'navigate') {
    // Network first so updates show up immediately; only the two app pages are cached as the offline shell.
    const scope = new URL(self.registration.scope);
    const rel = url.pathname.slice(scope.pathname.length);
    const dir = rel === '' || rel === 'index.html' ? '' : LANG_DIRS.find((d) => rel === d || rel === `${d}index.html`);
    const shellKey = dir === undefined ? null : `./${dir}`;
    e.respondWith(fetch(req).then((res) => {
      if (shellKey && res.ok && (res.headers.get('content-type') || '').includes('text/html')) {
        const copy = res.clone();
        caches.open(CACHE).then((c) => c.put(shellKey, copy));
      }
      return res;
    }).catch(async () => (await caches.match(shellKey || './')) || Response.error()));
    return;
  }
  e.respondWith(caches.match(req).then((hit) => hit || fetch(req).then((res) => {
    if (res.ok && res.type === 'basic') { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(req, copy)); }
    return res;
  })));
});
