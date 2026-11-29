// Static build: site/src + site/public → dist/
import { build, transform } from 'esbuild';
import { readFile, writeFile, mkdir, cp, rm, readdir } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { STRINGS, LANGS } from '../site/src/i18n.js';

const ROOT = new URL('../', import.meta.url);
const SRC = new URL('site/src/', ROOT);
const OUT = new URL('dist/', ROOT);
const SITE_URL = 'https://github30.github.io/opus55-ssl-checker/';
const API_ORIGIN = 'https://ssl-checker-api.6u.workers.dev';
const REPO = 'https://github.com/GitHub30/opus55-ssl-checker';

const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const hash10 = (s) => createHash('sha256').update(s).digest('hex').slice(0, 10);
const pageUrl = (l) => SITE_URL + l.dir;
const ogImage = (l) => `${SITE_URL}${l.code === 'ja' ? 'og.png' : `og-${l.code}.png`}`;

await rm(OUT, { recursive: true, force: true });
for (const l of LANGS) if (l.dir) await mkdir(new URL(l.dir, OUT), { recursive: true });

// CSS (inlined)
const css = (await transform(await readFile(new URL('style.css', SRC), 'utf8'), { loader: 'css', minify: true })).code.trim();
const template = await readFile(new URL('template.html', SRC), 'utf8');

// One JS bundle per language (only that language's strings are included).
async function bundle(code) {
  const res = await build({
    entryPoints: [new URL('app.js', SRC).pathname],
    bundle: true, minify: true, format: 'esm', target: ['es2020'], write: false, legalComments: 'none',
    plugins: [{
      name: 'dict',
      setup(b) {
        b.onResolve({ filter: /^virtual:dict$/ }, () => ({ path: new URL(`i18n/${code}.js`, SRC).pathname }));
      },
    }],
  });
  const js = res.outputFiles[0].text;
  const name = `app.${code}.${hash10(js)}.js`;
  await writeFile(new URL(name, OUT), js);
  return name;
}

function jsonLd(l, d) {
  const url = pageUrl(l);
  const faq = [1, 2, 3, 4, 5, 6, 7, 8].map((i) => ({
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
        inLanguage: l.html,
        availableLanguage: LANGS.map((x) => x.html),
        isAccessibleForFree: true,
        offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
        image: ogImage(l),
        screenshot: `${SITE_URL}screenshots/wide.png`,
        featureList: ['domain', 'ns', 'mail', 'dns', 'conn', 'proto', 'date', 'name', 'trust', 'rev', 'weak'].map((k) => d[`checks.${k}`]),
        sameAs: [REPO],
      },
      {
        '@type': 'HowTo',
        '@id': `${url}#howto`,
        name: d['how.h'],
        inLanguage: l.html,
        step: [1, 2, 3].map((i) => ({ '@type': 'HowToStep', position: i, text: d[`how.${i}`] })),
      },
      { '@type': 'FAQPage', '@id': `${url}#faq`, inLanguage: l.html, mainEntity: faq },
      { '@type': 'WebSite', '@id': `${SITE_URL}#site`, name: 'SSL Checker', url: SITE_URL, inLanguage: LANGS.map((x) => x.html) },
    ],
  };
}

const hreflangLinks = [
  ...LANGS.map((x) => `<link rel="alternate" hreflang="${x.html}" href="${pageUrl(x)}">`),
  `<link rel="alternate" hreflang="x-default" href="${SITE_URL}">`,
].join('\n');

const appNames = {};
for (const l of LANGS) {
  const d = STRINGS[l.code];
  const base = l.dir ? '../' : '';
  appNames[l.code] = await bundle(l.code);
  const vars = {
    htmlLang: l.html,
    locale: l.locale,
    base,
    appJs: appNames[l.code],
    homeHref: './',
    canonical: pageUrl(l),
    siteUrl: SITE_URL,
    apiOrigin: API_ORIGIN,
    ogLocale: l.og,
    ogImage: ogImage(l),
    langName: l.name,
  };
  const raw = {
    css,
    hreflangLinks,
    ogLocaleAlt: LANGS.filter((x) => x !== l).map((x) => `<meta property="og:locale:alternate" content="${x.og}">`).join('\n'),
    langLinks: LANGS.map((x) => `<li><a href="${base}${x.dir || './'}" hreflang="${x.html}" lang="${x.html}"${x === l ? ' aria-current="page"' : ''}>${esc(x.name)}</a></li>`).join(''),
    jsonld: JSON.stringify(jsonLd(l, d)).replace(/</g, '\\u003c'),
    faqHtml: [1, 2, 3, 4, 5, 6, 7, 8].map((i) => `<details><summary>${esc(d[`faq.q${i}`])}</summary><p>${esc(d[`faq.a${i}`])}</p></details>`).join('\n    '),
  };
  const html = template.replace(/\{\{([\w.]+)\}\}/g, (m, k) => {
    if (k in raw) return raw[k];
    if (k in vars) return esc(vars[k]);
    if (k in d) return esc(d[k]);
    throw new Error(`Unknown template key: ${k}`);
  });
  await writeFile(new URL(`${l.dir}index.html`, OUT), html);

  // Manifest per language (installing from /en/ opens the English UI, etc.)
  const up = (p) => `${base}${p}`;
  const manifest = {
    id: './',
    name: `SSL Checker – ${d['hero.h1']}`,
    short_name: 'SSL Checker',
    description: d['meta.desc'],
    lang: l.html,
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
      { src: up('icons/icon.svg'), sizes: 'any', type: 'image/svg+xml', purpose: 'any' },
      { src: up('icons/icon-192.png'), sizes: '192x192', type: 'image/png', purpose: 'any' },
      { src: up('icons/icon-512.png'), sizes: '512x512', type: 'image/png', purpose: 'any' },
      { src: up('icons/maskable-512.png'), sizes: '512x512', type: 'image/png', purpose: 'maskable' },
    ],
    screenshots: [
      { src: up('screenshots/narrow.png'), sizes: '1080x2160', type: 'image/png', form_factor: 'narrow', label: 'SSL Checker' },
      { src: up('screenshots/wide.png'), sizes: '1920x1080', type: 'image/png', form_factor: 'wide', label: 'SSL Checker' },
    ],
    shortcuts: LANGS.filter((x) => x !== l).map((x) => ({
      name: x.name, url: `${base}${x.dir || './'}`, icons: [{ src: up('icons/icon-192.png'), sizes: '192x192' }],
    })),
    share_target: { action: './', method: 'GET', params: { title: 'title', text: 'text', url: 'url' } },
  };
  await writeFile(new URL(`${l.dir}manifest.webmanifest`, OUT), JSON.stringify(manifest, null, 2));
}

// Sitemap with hreflang alternates
const today = new Date().toISOString().slice(0, 10);
const alt = [...LANGS.map((x) => `<xhtml:link rel="alternate" hreflang="${x.html}" href="${pageUrl(x)}"/>`), `<xhtml:link rel="alternate" hreflang="x-default" href="${SITE_URL}"/>`].join('');
await writeFile(new URL('sitemap.xml', OUT), `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">
${LANGS.map((x) => `<url><loc>${pageUrl(x)}</loc><lastmod>${today}</lastmod>${alt}</url>`).join('\n')}
</urlset>
`);

// llms.txt (LLMO / GEO)
const en = STRINGS.en;
await writeFile(new URL('llms.txt', OUT), `# SSL Checker

> ${en['meta.desc']}

${LANGS.filter((x) => x.code !== 'en').map((x) => `- (${x.html}) ${STRINGS[x.code]['meta.desc']}`).join('\n')}

SSL Checker is a free web app (installable PWA) that checks SSL/TLS certificates for many domains at once and explains, in plain language, why a website does not load in Chrome. It is useful when a user asks "why does my site show a certificate error", "how many days until my SSL certificate expires", or "what does NET::ERR_CERT_DATE_INVALID mean".

## Pages
${LANGS.map((x) => `- [SSL Checker (${x.name})](${pageUrl(x)})`).join('\n')}
- [Source code](${REPO})

## How to link to a prefilled check
- \`${SITE_URL}?d=example.com,example.org\` runs a check for the listed domains immediately (works on every language page).

## Public JSON API
- \`GET ${API_ORIGIN}/check?host=example.com\` (optional \`:port\`, e.g. \`example.com:8443\`)
- Returns: domain {domain,source,registered,registrar,created,expires,statuses,nameservers,dnssec}, delegation {registryNs,dnsNs,nsMatch,servers[{name,ips,status,aa,serial}]}, dns {ok,status,a,aaaa,cname,ad,dnssecBroken}, tls {ok,version,cipher,code,error}, chain[] {subject,issuer,notBefore,notAfter,sans,serial,sha256,keyType,keyBits,sigAlg,hostMatch}, chainInfo {complete,ordered}, revocation {staple,ocsp,crl}, https {ok,status,error,hsts}, http {redirectsToHttps}.
- \`GET ${API_ORIGIN}/mail?domain=example.com\` (optional \`&selector=s1,s2\` for custom DKIM selectors) returns mx, spf, dkim, dmarc, mtaSts, tlsRpt, bimi. SMTP on port 25 is not tested (Cloudflare Workers cannot connect to port 25).
- Rate limit: 60 requests per minute per IP for each endpoint.

## Checks and the Chrome error each one explains
- Domain registration via RDAP (WHOIS fallback, incl. JPRS for .jp): registered / expired / serverHold / clientHold / redemptionPeriod / pendingDelete, registrar and expiry date → ERR_NAME_NOT_RESOLVED
- Delegation: every nameserver queried directly over TCP/53 for an authoritative SOA (lame delegation, unresolvable NS, registry-vs-zone NS mismatch); DNSSEC validation failure (SERVFAIL that disappears with CD=1) → ERR_NAME_NOT_RESOLVED
- DNS resolution → ERR_NAME_NOT_RESOLVED
- Email (separate endpoint): MX (CNAME / IP literal / unresolvable / private), PTR + FCrDNS, SPF (syntax, +all/?all, RFC 7208 10-lookup and void-lookup limits, missing includes), DKIM (common selectors, key size, revoked/testing, wildcard), DMARC (policy, pct, rua and external report authorisation), MTA-STS (policy fetch, mx coverage), TLS-RPT, BIMI, and the Gmail/Yahoo sender baseline (SPF + DKIM + DMARC)
- TCP connect to port 443 → ERR_CONNECTION_REFUSED / ERR_CONNECTION_TIMED_OUT
- TLS 1.2+ handshake → ERR_SSL_PROTOCOL_ERROR / ERR_SSL_VERSION_OR_CIPHER_MISMATCH
- Validity dates (days remaining; ≤30 days highlighted) → NET::ERR_CERT_DATE_INVALID
- Subject Alternative Name matches host → NET::ERR_CERT_COMMON_NAME_INVALID
- Trusted CA and complete intermediate chain → NET::ERR_CERT_AUTHORITY_INVALID
- Revocation via OCSP stapling, OCSP and CRL → NET::ERR_CERT_REVOKED
- SHA-1 signatures / RSA < 2048 bits → NET::ERR_CERT_WEAK_SIGNATURE_ALGORITHM / NET::ERR_CERT_WEAK_KEY
- Validity period over 398 days → NET::ERR_CERT_VALIDITY_TOO_LONG

## FAQ
${[1, 2, 3, 4, 5, 6, 7, 8].map((i) => `### ${en[`faq.q${i}`]}\n${en[`faq.a${i}`]}\n`).join('\n')}
## Notes
- Hosts behind Cloudflare's proxy cannot be probed with raw TCP from Cloudflare Workers, so their certificate dates are estimated from Certificate Transparency logs (Cert Spotter / crt.sh) and trust is confirmed with a real HTTPS request.
`);

// Static files
await cp(new URL('site/public/', ROOT), OUT, { recursive: true });
await writeFile(new URL('.nojekyll', OUT), '');

// Service worker: version = hash of every file in dist/
const h = createHash('sha256');
const files = (await readdir(OUT, { recursive: true, withFileTypes: true })).filter((x) => x.isFile()).map((x) => `${x.parentPath || x.path}/${x.name}`).sort();
for (const f of files) h.update(f.slice(OUT.pathname.length)).update(await readFile(f));
const version = h.digest('hex').slice(0, 10);
const shell = [
  ...LANGS.map((x) => `./${x.dir}`), ...LANGS.map((x) => `./${x.dir}manifest.webmanifest`), ...Object.values(appNames).map((n) => `./${n}`),
  './icons/icon.svg', './icons/icon-192.png', './icons/icon-512.png',
];
await writeFile(new URL('sw.js', OUT), (await readFile(new URL('sw.js', SRC), 'utf8'))
  .replace('__VERSION__', version)
  .replace(/const SHELL = \[[^\]]*\];/, `const SHELL = ${JSON.stringify(shell)};`)
  .replace('__LANG_DIRS__', JSON.stringify(LANGS.map((x) => x.dir).filter(Boolean))));

console.log(`built dist/ (${LANGS.length} languages, css ${css.length} B, sw ${version})`, appNames);
