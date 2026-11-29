// Static build: site/src + site/public → dist/
import { build, transform } from 'esbuild';
import { readFile, writeFile, mkdir, cp, rm } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { STRINGS } from '../site/src/i18n.js';

const ROOT = new URL('../', import.meta.url);
const SRC = new URL('site/src/', ROOT);
const OUT = new URL('dist/', ROOT);
const SITE_URL = 'https://github30.github.io/opus55-ssl-checker/';
const API_ORIGIN = 'https://ssl-checker-api.6u.workers.dev';
const REPO = 'https://github.com/GitHub30/opus55-ssl-checker';

const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

await rm(OUT, { recursive: true, force: true });
await mkdir(new URL('en/', OUT), { recursive: true });

// JS bundle
const js = await build({
  entryPoints: [new URL('app.js', SRC).pathname],
  bundle: true, minify: true, format: 'esm', target: ['es2020'], write: false, legalComments: 'none',
});
const appJs = js.outputFiles[0].text;
const appName = `app.${createHash('sha256').update(appJs).digest('hex').slice(0, 10)}.js`;
await writeFile(new URL(appName, OUT), appJs);

// CSS (inlined)
const css = (await transform(await readFile(new URL('style.css', SRC), 'utf8'), { loader: 'css', minify: true })).code.trim();
const template = await readFile(new URL('template.html', SRC), 'utf8');

function jsonLd(lang, d) {
  const url = lang === 'ja' ? SITE_URL : `${SITE_URL}en/`;
  const faq = [1, 2, 3, 4, 5, 6].map((i) => ({
    '@type': 'Question', name: d[`faq.q${i}`], acceptedAnswer: { '@type': 'Answer', text: d[`faq.a${i}`] },
  }));
  return {
    '@context': 'https://schema.org',
    '@graph': [
      {
        '@type': 'WebApplication',
        '@id': `${url}#app`,
        name: 'SSL Checker',
        alternateName: d['hero.h1'],
        url,
        description: d['meta.desc'],
        applicationCategory: 'DeveloperApplication',
        applicationSubCategory: 'SSL/TLS certificate checker',
        operatingSystem: 'Any (web browser)',
        browserRequirements: 'Requires JavaScript',
        inLanguage: lang,
        isAccessibleForFree: true,
        offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
        image: `${SITE_URL}og.png`,
        screenshot: `${SITE_URL}og.png`,
        featureList: [d['checks.dns'], d['checks.conn'], d['checks.proto'], d['checks.date'], d['checks.name'], d['checks.trust'], d['checks.rev'], d['checks.weak']],
        sameAs: [REPO],
      },
      {
        '@type': 'HowTo',
        '@id': `${url}#howto`,
        name: d['how.h'],
        step: [1, 2, 3].map((i) => ({ '@type': 'HowToStep', position: i, text: d[`how.${i}`] })),
      },
      { '@type': 'FAQPage', '@id': `${url}#faq`, mainEntity: faq },
      { '@type': 'WebSite', '@id': `${SITE_URL}#site`, name: 'SSL Checker', url: SITE_URL, inLanguage: ['ja', 'en'] },
    ],
  };
}

for (const lang of ['ja', 'en']) {
  const d = STRINGS[lang];
  const isJa = lang === 'ja';
  const vars = {
    lang,
    altLang: isJa ? 'en' : 'ja',
    base: isJa ? '' : '../',
    homeHref: './',
    appJs: appName,
    canonical: isJa ? SITE_URL : `${SITE_URL}en/`,
    altHref: isJa ? 'en/' : '../',
    siteUrl: SITE_URL,
    apiOrigin: API_ORIGIN,
    ogLocale: isJa ? 'ja_JP' : 'en_US',
  };
  const raw = {
    css,
    jsonld: JSON.stringify(jsonLd(lang, d)).replace(/</g, '\\u003c'),
    faqHtml: [1, 2, 3, 4, 5, 6].map((i) => `<details><summary>${esc(d[`faq.q${i}`])}</summary><p>${esc(d[`faq.a${i}`])}</p></details>`).join('\n    '),
  };
  const html = template.replace(/\{\{([\w.]+)\}\}/g, (m, k) => {
    if (k in raw) return raw[k];
    if (k in vars) return esc(vars[k]);
    if (k in d) return esc(d[k]);
    throw new Error(`Unknown template key: ${k}`);
  });
  await writeFile(new URL(isJa ? 'index.html' : 'en/index.html', OUT), html);
}

// Manifests (one per language so installing from /en/ opens the English UI)
for (const lang of ['ja', 'en']) {
const isJa = lang === 'ja';
const manifest = {
  id: './',
  name: isJa ? 'SSL Checker – 証明書チェッカー' : 'SSL Checker – Certificate checker',
  short_name: 'SSL Checker',
  description: STRINGS[lang]['meta.desc'],
  lang,
  dir: 'ltr',
  start_url: './',
  scope: './',
  display: 'fullscreen',
  display_override: ['fullscreen', 'standalone', 'minimal-ui'],
  orientation: 'any',
  background_color: '#f8fafd',
  theme_color: '#f8fafd',
  categories: ['developer', 'utilities', 'productivity'],
  icons: [
    { src: 'icons/icon.svg', sizes: 'any', type: 'image/svg+xml', purpose: 'any' },
    { src: 'icons/icon-192.png', sizes: '192x192', type: 'image/png', purpose: 'any' },
    { src: 'icons/icon-512.png', sizes: '512x512', type: 'image/png', purpose: 'any' },
    { src: 'icons/maskable-512.png', sizes: '512x512', type: 'image/png', purpose: 'maskable' },
  ],
  screenshots: [
    { src: 'screenshots/narrow.png', sizes: '1080x2160', type: 'image/png', form_factor: 'narrow', label: 'SSL Checker results' },
    { src: 'screenshots/wide.png', sizes: '1920x1080', type: 'image/png', form_factor: 'wide', label: 'SSL Checker results' },
  ],
  shortcuts: [
    isJa ? { name: 'English', short_name: 'EN', url: './en/', icons: [{ src: 'icons/icon-192.png', sizes: '192x192' }] }
      : { name: '日本語', short_name: 'JA', url: '../', icons: [{ src: '../icons/icon-192.png', sizes: '192x192' }] },
  ],
  share_target: { action: './', method: 'GET', params: { title: 'title', text: 'text', url: 'url' } },
};
if (!isJa) {
  for (const i of [...manifest.icons, ...manifest.screenshots]) i.src = `../${i.src}`;
}
await writeFile(new URL(isJa ? 'manifest.webmanifest' : 'en/manifest.webmanifest', OUT), JSON.stringify(manifest, null, 2));
}

// Sitemap
const today = new Date().toISOString().slice(0, 10);
const alt = `<xhtml:link rel="alternate" hreflang="ja" href="${SITE_URL}"/><xhtml:link rel="alternate" hreflang="en" href="${SITE_URL}en/"/><xhtml:link rel="alternate" hreflang="x-default" href="${SITE_URL}"/>`;
await writeFile(new URL('sitemap.xml', OUT), `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">
<url><loc>${SITE_URL}</loc><lastmod>${today}</lastmod>${alt}</url>
<url><loc>${SITE_URL}en/</loc><lastmod>${today}</lastmod>${alt}</url>
</urlset>
`);

// llms.txt (LLMO / GEO)
const en = STRINGS.en, ja = STRINGS.ja;
await writeFile(new URL('llms.txt', OUT), `# SSL Checker

> ${en['meta.desc']}

${ja['meta.desc']}

SSL Checker is a free web app (installable PWA) that checks SSL/TLS certificates for many domains at once and explains, in plain language, why a website does not load in Chrome. It is useful when a user asks "why does my site show a certificate error", "how many days until my SSL certificate expires", or "what does NET::ERR_CERT_DATE_INVALID mean".

## Pages
- [SSL Checker (日本語)](${SITE_URL}): main tool, Japanese UI
- [SSL Checker (English)](${SITE_URL}en/): main tool, English UI
- [Source code](${REPO}): MIT licensed

## How to link to a prefilled check
- \`${SITE_URL}?d=example.com,example.org\` runs a check for the listed domains immediately.

## Public JSON API
- \`GET ${API_ORIGIN}/check?host=example.com\` (optional \`:port\`, e.g. \`example.com:8443\`)
- Returns: dns {ok,status,a,aaaa,cname}, tls {ok,version,cipher,code,error}, chain[] {subject,issuer,notBefore,notAfter,sans,serial,sha256,keyType,keyBits,sigAlg,hostMatch}, chainInfo {complete,ordered}, revocation {staple,ocsp,crl}, https {status,hsts}, http {redirectsToHttps}.
- Rate limit: 60 requests per minute per IP.

## Checks and the Chrome error each one explains
- DNS resolution → ERR_NAME_NOT_RESOLVED
- TCP connect to port 443 → ERR_CONNECTION_REFUSED / ERR_CONNECTION_TIMED_OUT
- TLS 1.2+ handshake → ERR_SSL_PROTOCOL_ERROR / ERR_SSL_VERSION_OR_CIPHER_MISMATCH
- Validity dates (days remaining; ≤30 days highlighted) → NET::ERR_CERT_DATE_INVALID
- Subject Alternative Name matches host → NET::ERR_CERT_COMMON_NAME_INVALID
- Trusted CA and complete intermediate chain → NET::ERR_CERT_AUTHORITY_INVALID
- Revocation via OCSP stapling, OCSP and CRL → NET::ERR_CERT_REVOKED
- SHA-1 signatures / RSA < 2048 bits → NET::ERR_CERT_WEAK_SIGNATURE_ALGORITHM / NET::ERR_CERT_WEAK_KEY
- Validity period over 398 days → NET::ERR_CERT_VALIDITY_TOO_LONG

## FAQ
${[1, 2, 3, 4, 5, 6].map((i) => `### ${en[`faq.q${i}`]}\n${en[`faq.a${i}`]}\n`).join('\n')}
## Notes
- Hosts behind Cloudflare's proxy cannot be probed with raw TCP from Cloudflare Workers, so their certificate dates are estimated from Certificate Transparency logs (Cert Spotter / crt.sh) and trust is confirmed with a real HTTPS request.
`);

// Static files
await cp(new URL('site/public/', ROOT), OUT, { recursive: true });
await writeFile(new URL('.nojekyll', OUT), '');

// Service worker: version = hash of every file in dist/
const { readdir } = await import('node:fs/promises');
const h = createHash('sha256');
for (const f of (await readdir(OUT, { recursive: true, withFileTypes: true })).filter((d) => d.isFile()).map((d) => `${d.parentPath || d.path}/${d.name}`).sort()) {
  h.update(f.slice(OUT.pathname.length)).update(await readFile(f));
}
const hash = h.digest('hex').slice(0, 10);
await writeFile(new URL('sw.js', OUT), (await readFile(new URL('sw.js', SRC), 'utf8')).replace('__VERSION__', hash).replace('__APPJS__', appName));

console.log(`built dist/ (app.js ${appJs.length} B, css ${css.length} B, sw ${hash})`);
