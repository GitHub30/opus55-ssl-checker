「サイトが見れないんだけど…」

この一言から始まる調査、毎回つらくないですか？ 証明書が切れたのか、DNSなのか、ドメインそのものが失効したのか、サーバーが落ちているのか。ブラウザのエラー画面とにらめっこしながら `openssl s_client` と `dig` と `whois` を順番に叩く、あの時間です。

そこで **ドメインを貼るだけで「Chromeで表示されない原因」まで日本語で教えてくれる SSL Checker** を、AI（Claude Code）と一緒に作りました。

**▶ アプリ: https://github30.github.io/opus55-ssl-checker/**
**▶ ソース: https://github.com/GitHub30/opus55-ssl-checker**

![スマホでの結果画面](https://github30.github.io/opus55-ssl-checker/article/mobile.png)

:::note info
**TL;DR**
- 複数ドメインを一括チェック。証明書の**残り日数**をリングで表示し、30日以内は黄色、7日以内と期限切れは赤
- 「`NET::ERR_CERT_DATE_INVALID` が出ます。原因は期限切れです」のように、**Chromeのエラーコードと原因**をセットで表示
- 証明書だけでなく、**ドメインの登録状態・WHOIS/RDAPステータス・ネームサーバー・DNSSEC**まで診断
- ブラウザでは証明書を読めないので、**Cloudflare Workers で TLS の ClientHello を手組み**して証明書を取得
- **ランタイム依存ゼロ**。X.509 / OCSP / CRL / DNS / WHOIS のパーサーは全部自前
- Lighthouse **全項目100点**、フルスクリーンPWA、5言語対応
- AIに**敵対的レビュー**をさせたら34件の指摘が出た話も書きました
:::

# 何ができるのか

## 1. ドメインを貼るだけで一括診断

改行・カンマ区切りのリストはもちろん、**メールやチャットの文章をそのまま貼っても**ドメインだけを抜き出します。

![日本語の文章からドメインを抽出](https://github30.github.io/opus55-ssl-checker/article/extract.png)

`index.html` のようなファイル名や、`admin@` のようなメールアドレスのローカル部は除外し、ドメイン部分（`corp.example.org`）だけを拾います。

## 2. 「なぜ表示されないか」を Chrome のエラーコードで答える

DigiCert の [SSL Checker](https://www.digicert.com/ssl-checker) を参考に、チェック項目ごとに ✓ / ! / ✕ で表示します。いちばん重要な原因は**見出しに1行で**出します。

![詳細パネル](https://github30.github.io/opus55-ssl-checker/article/detail.png)

| 検査 | 問題があるときに Chrome で出るエラー |
|---|---|
| ドメインが登録済みで、期限切れ・停止(hold)になっていないか | `ERR_NAME_NOT_RESOLVED` |
| ネームサーバーが正しく応答するか / DNSSEC | `ERR_NAME_NOT_RESOLVED` |
| 443番ポートに接続できるか | `ERR_CONNECTION_REFUSED` / `ERR_CONNECTION_TIMED_OUT` |
| TLS 1.2以上でハンドシェイクできるか | `ERR_SSL_PROTOCOL_ERROR` / `ERR_SSL_VERSION_OR_CIPHER_MISMATCH` |
| 有効期限 | `NET::ERR_CERT_DATE_INVALID` |
| SAN がホスト名と一致するか | `NET::ERR_CERT_COMMON_NAME_INVALID` |
| 信頼されたCAか・中間証明書が揃っているか | `NET::ERR_CERT_AUTHORITY_INVALID` |
| 失効していないか（OCSP Stapling / OCSP / CRL） | `NET::ERR_CERT_REVOKED` |
| SHA-1署名・2048bit未満のRSA | `NET::ERR_CERT_WEAK_SIGNATURE_ALGORITHM` / `NET::ERR_CERT_WEAK_KEY` |
| 有効期間が398日を超えていないか | `NET::ERR_CERT_VALIDITY_TOO_LONG` |

[badssl.com](https://badssl.com/) のテスト用ドメインは、期限切れ・ホスト名不一致・自己署名・信頼されないルート・中間証明書不足・失効・DHE専用のどれも、それぞれ別の原因として判定できます。

![PCのダークモード](https://github30.github.io/opus55-ssl-checker/article/desktop-dark.png)

## 3. 証明書の外側にある原因：ドメイン失効・hold・DNSSEC

「証明書は問題ないのに見られない」の原因は、だいたいドメインかDNSにあります。そこで次も診断します。

- **未登録 / 失効**：RDAP で 404 なら「ドメインが登録されていません」
- **停止**：`serverHold` / `clientHold`（支払い忘れ・登録者情報の未確認でよく起きます）
- **期限切れ後**：`redemptionPeriod` / `pendingDelete`
- **ドメインの有効期限**：30日以内なら警告。証明書とは別に表示します
- **ネームサーバー**：各NSに**直接 TCP で SOA を問い合わせて**、lame delegation（委任先が応答しない）を検出します
- **DNSSEC**：検証エラーなのかどうかを判別します

![ドメイン・DNSの診断](https://github30.github.io/opus55-ssl-checker/article/domain.png)

## 4. そのほか

- 共有リンク（`?d=a.com,b.com` を開くとすぐにチェック開始）
- **CSV / JSON のダウンロードとコピー**（JSON にはAPIの生データも入れています）
- フルスクリーンPWA、オフライン対応、Web Share Target（他アプリからテキストを「共有」で渡せます）
- 日本語 / English / 简体中文 / 한국어 / Tiếng Việt

![エクスポート](https://github30.github.io/opus55-ssl-checker/article/export.png)
![言語メニュー](https://github30.github.io/opus55-ssl-checker/article/lang.png)

# アーキテクチャ

```
┌──────────────────────────┐      GET /check?host=…      ┌──────────────────────────────┐
│ GitHub Pages (静的PWA)    │ ──────────────────────────▶ │ Cloudflare Workers (API)       │
│ vanilla JS / 依存ゼロ     │ ◀────────── JSON ────────── │  ├ raw TLS 1.2 probe (TCP 443) │
│ 入力解析・診断・i18n       │                             │  ├ X.509 / OCSP / CRL パーサー │
└──────────────────────────┘                             │  ├ DoH / DNS over TCP (53)     │
                                                         │  ├ RDAP / WHOIS (TCP 43)       │
                                                         │  └ CT ログ (Cert Spotter)      │
                                                         └──────────────────────────────┘
```

フロントは**「生データ → 診断」の純粋関数**（`diagnose.js`）にしています。APIは事実だけを返し、「何が原因か」「Chromeでは何と出るか」の判断と多言語化はフロントで行います。テストも書きやすくなります。

# 技術的に面白かったところ

## ① ブラウザから証明書は読めない → ClientHello を手で組む

最初の壁がこれです。`fetch()` しても、証明書の中身はJavaScriptから取れません。

Cloudflare Workers には `cloudflare:sockets` の `connect()` があり、生のTCPソケットを開けます。ただし `startTls()` 後も証明書を取り出すAPIはありません。

そこで、**TLSハンドシェイクを自分で途中までやる**ことにしました。ポイントは、**わざと TLS 1.2 までしか提示しない**ことです。TLS 1.3 では Certificate メッセージが暗号化されますが、1.2 なら ServerHello → Certificate → ServerHelloDone が**平文で**届きます。

```js:worker/src/tls.js（説明用に簡略化）
export function buildClientHello(sni) {
  const random = crypto.getRandomValues(new Uint8Array(32));
  const exts = [];
  exts.push(...sniExt(sni));
  exts.push(...ext(5, [1, 0, 0, 0, 0]));   // status_request → OCSP Stapling も受け取る
  exts.push(...ext(18, []));               // signed_certificate_timestamp
  exts.push(...ext(0xff01, [0]));          // renegotiation_info → セキュア再ネゴシエーション判定
  // supported_versions を付けない = 最大 TLS 1.2
  const body = [3, 3, ...random, 0, ...u16(suites.length), ...suites, 1, 0, ...u16(exts.length), ...exts];
  return new Uint8Array([0x16, 3, 1, ...u16(body.length + 4), 1, ...u24(body.length), ...body]);
}
```

ServerHelloDone まで読んだら、そこでソケットを閉じます。鍵交換はしません。これで証明書チェーン、OCSP Staple、暗号スイート、セキュア再ネゴシエーションの有無が取れます。

あとは**DERパーサーを自前で書いて** X.509 を読みます。SAN / AIA / CRL配布点 / 証明書ポリシー（EV/OV/DV）/ SCT数 / 鍵長 / 署名アルゴリズムまで、依存ゼロ・数百行です。

:::note warn
**Cloudflare 配下のサイトには raw TCP で接続できません**
Workers から Cloudflare 自身のIPへの `connect()` はブロックされます。そのため Cloudflare 経由のサイトは、
1. 実際に `fetch()` して Workers の検証器で信頼性を確認し（不正な証明書なら 526）
2. 有効期限は **Certificate Transparency ログ（Cert Spotter）から推定**

しています。画面上は「CTログ推定」と明示します。ワイルドカード証明書は親ドメイン名でCTに記録されるので、親ドメインでも検索するのがコツです。
:::

## ② 「本当にChromeで見られるか」は Workers の fetch に聞く

手組みのハンドシェイクは「何が返ってきたか」はわかりますが、「信頼できるか」までは判定できません。ルートストアを持っていないからです。

そこで、同じホストに普通の `fetch()` もします。**Workers のランタイムは証明書を厳格に検証**し、不正な証明書には 526、ハンドシェイク失敗には 525 を返します。この結果を「厳格なクライアントでの成否」として扱います。

たとえば `dh480.badssl.com` は、生プローブではDHEで接続できますが、fetch は 525 になります。Chrome は DHE を廃止済みなので、「TLSの暗号設定がChromeに対応していません（`ERR_SSL_VERSION_OR_CIPHER_MISMATCH`）」と判定できます。

## ③ 失効確認：OCSP と、ちゃんとパースする CRL

- OCSP は SHA-1 の CertID（issuerNameHash / issuerKeyHash / serial）でリクエストを組みます。レスポンスは CertID の一致と鮮度（thisUpdate / nextUpdate）をチェックします
- Let's Encrypt は 2025年に OCSP を終了しているので、**CRL も必須**です。最初は「CRL のバイト列に serial が含まれるか」を検索するだけでした。しかし後述のレビューで「短い serial だと誤検知する」と指摘され、issuer 照合と `revokedCertificates` 内だけを比較する実装に直しました

## ④ ドメイン：RDAP が無い TLD は WHOIS を TCP 43 で

RDAP（WHOISの後継、JSONで返る）は IANA のブートストラップから問い合わせ先を引けます。ただ、**`.jp` `.io` `.vn` `.de` などは RDAP がありません**。

そこで Workers から **TCP 43番で WHOIS** を話します。`.jp` は JPRS に `example.co.jp/e`（英語出力）を投げ、`[State] Connected (2027/03/31)` のような独自フォーマットもパースします。

## ⑤ ネームサーバーに「直接」聞く

DoH で NS レコードを引くだけでは、lame delegation（NSとして登録されているのに、そのゾーンを持っていないサーバー）を見逃します。そこで、**各ネームサーバーのIPにDNSメッセージを手組みして TCP 53番で SOA を問い合わせ**、AAフラグとシリアルを確認しています。

```js:worker/src/dnstcp.js（抜粋）
// RD=0: リカーシブではなく、そのサーバー自身の権威応答を聞く
const msg = [id >> 8, id & 255, 0x00, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, ...qname, 0, 6, 0, 1];
```

## ⑥ DNSSEC の検証失敗は「CD=1 で聞き直す」で判別

SERVFAIL は原因の幅が広いエラーです。そこで、**検証を無効にするCDフラグを立てて再問い合わせ**し、それで引けるなら DNSSEC の検証失敗と判定します（`dnssec-failed.org` で確認しました）。「DNSSECを有効にしたままDNSを移行して、DSレコードを消し忘れた」系の事故がすぐわかります。

## ⑦ 日本語の文章からドメインを抜く罠

最初は Unicode ドメイン（IDN）にも対応しようとして、ラベルに `\p{L}` を許可していました。すると、

```
「下記の件 example.comの証明書が切れています」
→ example.xn--com-u63bpb1e6dwc2hrf0212b1h6b6qcfu3q  😇
```

**日本語は単語の間にスペースがない**ので、「の証明書が…」までドメインの一部として punycode 化されていました。対策は次のとおりです。

- 自由文からの抽出は **ASCIIラベルのみ**
- IDN は `https://日本語.jp/` のように **URL の形で書かれたときだけ**拾う
- リスト入力でも、**ASCII と非ASCII が混ざったラベル**（`comの`）は文章とみなす

# Lighthouse 100点のためにやったこと

![Lighthouse](https://github30.github.io/opus55-ssl-checker/article/lighthouse.png)

- **フレームワークなし**（vanilla JS + esbuild）。JS は gzip で約17KB
- **CSS は HTML にインライン**。外部フォントなし（システムフォント）
- **言語ごとに JS を分割**。esbuild のプラグインで `virtual:dict` を言語ごとの辞書に解決し、日本語ページには日本語の文字列しか入れていません
- 色のコントラストは明暗両テーマで AA 以上。警告の黄色は文字用に濃い色を別途用意しています
- タップ領域は 48px 以上。`aria-live` で進捗を読み上げ、日数リングは `aria-hidden` にして、残り日数はスクリーンリーダー用のテキストで別途提供
- 結果カードの並べ替えでノードを動かすとフォーカスが飛ぶので、**順序が変わったときだけ** DOM を移動

SEO / LLMO（AIに引用されるための最適化）では、`WebApplication` / `FAQPage` / `HowTo` の JSON-LD、5言語の `hreflang`、言語別の OGP 画像、`llms.txt` を用意しました。

# AIと作ってみてわかったこと

ここからが本題かもしれません。

## 「敵対的レビュー」をさせたら34件出た

ひととおり動いた段階で、**実装したAIとは別のコンテキストのAIエージェント2体**に「壊しにいけ」と依頼しました（API担当とフロント担当）。結果、**APIで16件、フロントで18件**の指摘が出ました。抜粋します。

| 重大度 | 指摘 | 中身 |
|---|---|---|
| 中 | **SSRF** | 自作の証明書に「OCSP URL = 任意のURL」と書けば、APIに任意のURLを叩かせられる |
| 中 | メモリDoS | CRL / OCSP のレスポンスにサイズ上限がない（chunked転送で200MB送られると死ぬ） |
| 中 | CRL の誤判定 | バイト列検索なので、短い serial は誤って「失効」、HTMLのソフト404は「正常」と判定される |
| 中 | Cloudflare の 52x | 530 などの Cloudflare エラーページを「HTTPS成功」と判定していた |
| 低〜中 | CPU が二次関数的に増加 | 1バイトずつ届く TLS レコードを毎回 concat していた（Workers 無料プランのCPU制限を簡単に超える） |
| 高 | 日本語の抽出バグ | 前述の `example.comの` 問題 |
| 高 | 誤った「正常」 | Cloudflare 配下でオリジンが落ちていても「正常に表示されます」と出る |
| 中 | 二重実行 | Ctrl+Enter を連打すると同じチェックが3倍走る |
| 中 | フォーカス消失 | 結果が届くたびにキーボードフォーカスが body に飛ぶ |

**どれも「動作確認では気づかない」種類のバグ**です。自分で書いたコードの「意図」を知っているレビュアーは、意図どおりに読んでしまいます。前提を共有しない別エージェントに「壊せ」と頼むのは、人間のチームでもAIでも効果がありました。

なお SSRF は、「証明書に書かれたURLを取りに行くのは、**厳格な検証で信頼された証明書のときだけ**」というゲートで対処しました。

## ただし、最後に見つけたのは人間だった

実際にスマホから使ってみると、**「再チェックすると結果が変わる」**ことに2回気づきました。

- `incomplete-chain.badssl.com` が「—（日数なし）／正常に表示されます」になる
- `revoked.badssl.com` が「失効」から「改善が必要」に変わる

AIはクラウド上の実行環境から何度叩いても再現できませんでした。原因はこうです。

1. Workers はユーザーに近い拠点（おそらく東京）で動く。そこから米国の badssl.com への接続が**たまにタイムアウト**していたと考えられる
2. 生プローブ失敗時の CT フォールバックが、**ワイルドカード証明書を親ドメインで探していなかった**
3. 上の SSRF 対策で「HTTPS fetch 成功時だけ失効確認」にしていたため、**fetch が一時的に失敗すると失効確認ごと消えていた**
4. 証明書情報が取れていないのに、診断が「正常」と言っていた

対策として、生プローブと HTTPS fetch を**一時的な失敗のときだけ1回リトライ**するようにしました。リトライしても失敗する場合は、**公的CAのホスト名に限って**失効確認を続けます。「情報が取れていない」ときは、決して「正常」と言わないようにもしました。

**セキュリティ対策が、別の場所で可用性の問題を生んでいた**、というのは人間の開発でもよくある話です。現実のネットワークで、現実のユーザーとして触ることは、まだ人間の大事な仕事だと感じました。

## AIへの頼み方で効いたこと

- **目的を書く**：「SSL証明書を確認したい」ではなく、「**Webサイトが表示されない原因をすばやく特定したい**」と伝えたことで、ドメイン失効・NS・DNSSEC まで診断が広がりました
- **品質基準を数値で渡す**：「Lighthouse全項目100」「敵対的レビュー」を最初の仕様に入れる
- **スクショで返す**：「なぜ再チェックで結果が変わるのか」とスクショ付きで聞くと、原因の仮説・修正・再発防止のテストまで一気に進みます

# 数字で見る

| 項目 | 値 |
|---|---|
| ランタイム依存パッケージ | **0** |
| Worker（API）のコード | 約1,500行（TLS / X.509 / OCSP / CRL / DNS / WHOIS） |
| フロントのコード | 約1,250行 + 5言語の辞書 |
| ユニットテスト | 44件 |
| 初回表示の転送量 | HTML 約9KB + JS 約17KB（gzip） |
| Lighthouse | 100 / 100 / 100 / 100 |

# まとめ

- ブラウザでは見えない証明書も、**Workers で TLS 1.2 の ClientHello を手組み**すれば取れる
- 「サイトが見られない」の原因は証明書だけではない。**ドメイン・NS・DNSSEC まで一気に見る**と切り分けが速い
- AI開発では、**別エージェントによる敵対的レビュー**と、**人間による実環境テスト**の両方が効く

「これ、うちの監視にも欲しい」「この診断ロジックはおかしい」など、コメントや Issue をお待ちしています。役に立ちそうだと思ったら **いいね・ストック** してもらえると、とても励みになります🙏

**▶ https://github30.github.io/opus55-ssl-checker/**
