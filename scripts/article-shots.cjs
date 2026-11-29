// Screenshots for the Qiita article → site/public/article/*.png (served by GitHub Pages)
// Usage: NODE_PATH=$(npm root -g) node scripts/article-shots.cjs [baseUrl]
const { chromium } = require('playwright');
const path = require('path');

const BASE = process.argv[2] || 'https://github30.github.io/opus55-ssl-checker/';
const OUT = path.join(__dirname, '../site/public/article');
const done = (p) => p.waitForFunction(() => document.querySelectorAll('.item').length && !document.querySelector('.item.loading'), null, { timeout: 120000 });

(async () => {
  const b = await chromium.launch();
  const page = async (opts) => b.newPage({ deviceScaleFactor: 2, ...opts });

  // 1. Mobile overview
  {
    const p = await page({ viewport: { width: 412, height: 915 }, colorScheme: 'light' });
    await p.goto(`${BASE}?d=www.digicert.com,github.com,expired.badssl.com,wrong.host.badssl.com,incomplete-chain.badssl.com,revoked.badssl.com,gdrgyufrrri557.com`);
    await done(p);
    await p.evaluate(() => document.getElementById('results').scrollIntoView());
    await p.waitForTimeout(700);
    await p.screenshot({ path: `${OUT}/mobile.png` });
    await p.close();
  }
  // 2. Desktop, dark
  {
    const p = await page({ viewport: { width: 1280, height: 860 }, colorScheme: 'dark', deviceScaleFactor: 1.5 });
    await p.goto(`${BASE}?d=www.digicert.com,github.com,expired.badssl.com,wrong.host.badssl.com,incomplete-chain.badssl.com,revoked.badssl.com`);
    await done(p);
    await p.evaluate(() => window.scrollTo(0, document.getElementById('results').offsetTop - 220));
    await p.waitForTimeout(700);
    await p.screenshot({ path: `${OUT}/desktop-dark.png` });
    await p.close();
  }
  // 3. Detail panel (like DigiCert's checker)
  {
    const p = await page({ viewport: { width: 430, height: 900 }, colorScheme: 'light' });
    await p.goto(`${BASE}?d=www.digicert.com`);
    await done(p);
    await p.click('.item .more');
    await p.waitForTimeout(400);
    await p.locator('.item').first().screenshot({ path: `${OUT}/detail.png` });
    await p.close();
  }
  // 4. Domain / DNS diagnosis
  {
    const p = await page({ viewport: { width: 430, height: 900 }, colorScheme: 'dark' });
    await p.goto(`${BASE}?d=gdrgyufrrri557.com,dnssec-failed.org`);
    await done(p);
    for (const m of await p.$$('.item .more')) await m.click();
    await p.waitForTimeout(400);
    await p.locator('#list').screenshot({ path: `${OUT}/domain.png` });
    await p.close();
  }
  // 5. Extraction from Japanese prose
  {
    const p = await page({ viewport: { width: 430, height: 700 }, colorScheme: 'light' });
    await p.goto(BASE);
    await p.fill('#q', 'お疲れさまです。昨日から https://shop.example.co.jp/cart が開けないと問い合わせがありました。\nあわせて「api.example.com」とexample.netの証明書も確認お願いします🙏\n（参考: admin@corp.example.org、ログ: index.html 200）');
    await p.waitForTimeout(400);
    await p.locator('#f').screenshot({ path: `${OUT}/extract.png` });
    await p.close();
  }
  // 6. Export menu
  {
    const p = await page({ viewport: { width: 430, height: 760 }, colorScheme: 'light' });
    await p.goto(`${BASE}?d=github.com,expired.badssl.com`);
    await done(p);
    await p.click('#export summary');
    await p.evaluate(() => window.scrollTo(0, document.getElementById('results').offsetTop - 8));
    await p.waitForTimeout(300);
    await p.screenshot({ path: `${OUT}/export.png`, clip: { x: 0, y: 0, width: 430, height: 520 } });
    await p.close();
  }
  // 7. Language menu (5 languages)
  {
    const p = await page({ viewport: { width: 430, height: 520 }, colorScheme: 'dark' });
    await p.goto(`${BASE}ko/`);
    await p.click('.langmenu summary');
    await p.waitForTimeout(300);
    await p.screenshot({ path: `${OUT}/lang.png` });
    await p.close();
  }
  await b.close();
  console.log('ok');
})();
