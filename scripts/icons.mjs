// Render PNG icons + OG image from SVG/HTML with the preinstalled Chromium.
// Usage: node scripts/icons.mjs            (icons + og)
//        node scripts/icons.mjs screenshots (needs `npm run serve` running)
import { createRequire } from 'node:module';
const { chromium } = createRequire(import.meta.url)('playwright');
import { readFile } from 'node:fs/promises';

const OUT = new URL('../site/public/', import.meta.url).pathname;
const svg = await readFile(`${OUT}icons/icon.svg`, 'utf8');
const browser = await chromium.launch();

async function shot(html, w, h, path) {
  const page = await browser.newPage({ viewport: { width: w, height: h }, deviceScaleFactor: 1 });
  await page.setContent(`<!doctype html><html><body style="margin:0">${html}</body></html>`);
  await page.screenshot({ path, omitBackground: false });
  await page.close();
}

if (process.argv[2] === 'screenshots') {
  const base = process.env.URL || 'http://localhost:4173/opus55-ssl-checker/';
  const q = '?d=www.digicert.com,github.com,expired.badssl.com,wrong.host.badssl.com,incomplete-chain.badssl.com,revoked.badssl.com';
  for (const [name, w, h, dpr] of [['narrow', 540, 1080, 2], ['wide', 1920, 1080, 1]]) {
    const page = await browser.newPage({ viewport: { width: w, height: h }, deviceScaleFactor: dpr, colorScheme: 'light' });
    await page.goto(base + q);
    await page.waitForFunction(() => !document.querySelector('.item.loading') && document.querySelectorAll('.item').length > 0, null, { timeout: 90000 });
    await page.evaluate(() => document.getElementById('results').scrollIntoView());
    await page.waitForTimeout(800);
    await page.screenshot({ path: `${OUT}screenshots/${name}.png` });
    await page.close();
  }
} else {
  const icon = (size) => svg.replace('<svg ', `<svg width="${size}" height="${size}" `);
  await shot(icon(192), 192, 192, `${OUT}icons/icon-192.png`);
  await shot(icon(512), 512, 512, `${OUT}icons/icon-512.png`);
  // Apple touch: full-bleed square (iOS rounds corners itself)
  const full = (size, scale) => `<div style="width:${size}px;height:${size}px;background:#0b57d0;display:grid;place-items:center">${svg.replace('<rect width="48" height="48" rx="12" fill="#0b57d0"/>', '').replace('<svg ', `<svg width="${Math.round(size * scale)}" height="${Math.round(size * scale)}" `)}</div>`;
  await shot(full(180, 0.9), 180, 180, `${OUT}icons/apple-touch-icon.png`);
  await shot(full(512, 0.72), 512, 512, `${OUT}icons/maskable-512.png`);

  // OGP images, one per language (og.png = Japanese default)
  const OG = {
    ja: ['SSL証明書チェッカー', '残り日数と「サイトが表示されない原因」を一括診断', 'ja'],
    en: ['SSL Certificate Checker', 'Days left & why a site won\u2019t load \u2014 many domains at once', 'en'],
    zh: ['SSL 证书检测工具', '批量查看证书剩余天数与网站打不开的原因', 'zh-CN'],
    ko: ['SSL 인증서 검사기', '남은 일수와 사이트가 열리지 않는 원인을 한 번에', 'ko'],
    vi: ['Kiểm tra chứng chỉ SSL', 'Số ngày còn lại & lý do web không mở được', 'vi'],
  };
  for (const [code, [title, sub, lang]] of Object.entries(OG)) {
    const og = `
  <div lang="${lang}" style="width:1200px;height:630px;box-sizing:border-box;padding:72px 80px;background:linear-gradient(135deg,#0b57d0,#062e6f);color:#fff;font-family:system-ui,'Noto Sans CJK ${lang === 'ko' ? 'KR' : lang === 'zh-CN' ? 'SC' : 'JP'}','Noto Sans',sans-serif;display:flex;flex-direction:column;justify-content:space-between">
    <div style="display:flex;align-items:center;gap:20px">${svg.replace('<svg ', '<svg width="84" height="84" ').replace('fill="#0b57d0"/>', 'fill="#ffffff22"/>')}<span style="font-size:44px;font-weight:700">SSL Checker</span></div>
    <div>
      <div style="font-size:64px;font-weight:800;line-height:1.15">${title}</div>
      <div style="font-size:32px;opacity:.9;margin-top:16px">${sub}</div>
    </div>
    <div style="display:flex;gap:18px">
      ${[['92', '#6dd58c', 'example.com'], ['27', '#ffb340', 'shop.example.jp'], ['0', '#ff8a80', 'old.example.net']].map(([d, c, h]) => `
      <div style="display:flex;align-items:center;gap:14px;background:#ffffff1a;border-radius:20px;padding:14px 22px">
        <div style="width:64px;height:64px;border-radius:50%;border:6px solid ${c};box-sizing:border-box;display:grid;place-items:center;font-size:24px;font-weight:800">${d}</div>
        <div style="font-size:24px">${h}</div></div>`).join('')}
    </div>
  </div>`;
    await shot(og, 1200, 630, `${OUT}${code === 'ja' ? 'og.png' : `og-${code}.png`}`);
  }
}
await browser.close();
console.log('done');
