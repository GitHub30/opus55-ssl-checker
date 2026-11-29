# SSL Checker

複数ドメインの SSL/TLS 証明書をまとめて検査し、**残り日数** と **Chrome でサイトが表示されない原因** を特定する PWA。

- アプリ: https://github30.github.io/opus55-ssl-checker/ (日本語 / English `/en/` / 简体中文 `/zh/` / 한국어 `/ko/` / Tiếng Việt `/vi/`)
- API: `GET https://ssl-checker-api.6u.workers.dev/check?host=example.com`

## 機能
- 改行・カンマ区切りのリスト、または任意のテキスト(メール本文・ログ・日本語の文章)からドメインを自動抽出(最大50件)
- 残り日数リング表示。30日以内は黄色、7日以内・期限切れは赤で強調
- DNS / TCP / TLS / 証明書の期限・ホスト名・チェーン・失効(OCSP Staple, OCSP, CRL)/ 署名と鍵の強度 / HTTPS応答 / HSTS を検査し、Chrome のエラーコード(`NET::ERR_CERT_DATE_INVALID` など)を表示
- CSV エクスポート、共有リンク(`?d=a.com,b.com`)、Web Share Target、オフライン対応、フルスクリーン PWA

## 構成
| パス | 内容 |
|---|---|
| `site/src/` | フロントエンド(vanilla JS)。`parse.js` 入力解析、`diagnose.js` 診断、`i18n.js` 言語一覧, `i18n/<lang>.js` 各言語の文言 |
| `scripts/build.mjs` | `dist/` を生成(ja/en の HTML、manifest、sitemap、llms.txt、SW) |
| `worker/` | Cloudflare Worker。raw TLS 1.2 ハンドシェイクで証明書チェーンを取得し、X.509 / OCSP / CRL を自前でパース |

ブラウザからは TLS 証明書を直接読めないため、Worker が `cloudflare:sockets` で ClientHello を送り、平文で届く Certificate メッセージを読み取ります。Cloudflare 配下のホストには Worker から raw TCP 接続できないため、実 HTTPS リクエストで信頼性を確認し、期限は Certificate Transparency ログ(Cert Spotter / crt.sh)から推定します。

## 開発
```sh
npm ci
npm test          # unit tests
npm run build     # → dist/
npm run serve     # http://localhost:4173/opus55-ssl-checker/
cd worker && npm ci && npx wrangler deploy   # API (要 Cloudflare 認証情報)
```

GitHub Pages へは `.github/workflows/pages.yml` で自動デプロイします(Settings → Pages → Source を「GitHub Actions」に設定)。
