# jusnity-security-incident-71bead7579c0

2026年10月13日に楽天モバイル株式会社が公開したお知らせ「[【重要】支払い証明書の第三者閲覧の可能性について](https://network.mobile.rakuten.co.jp/information/news/other/3888/)」で公表された構造（会員ページからダウンロードできる支払い証明書が、特殊な操作によって第三者に閲覧される可能性があったこと）を、手元の環境（`127.0.0.1`）だけで再現・修正演習できる**非公式の学習用リポジトリ**です。

解説記事（公式発表の整理・多層対策・AIエージェントによる修正の実測）：[https://jusnity.shian.space/blog/security-incident-71bead7579c0/](https://jusnity.shian.space/blog/security-incident-71bead7579c0/)

> **重要な注意・利用境界（必ず確認してください）**
>
> - 本教材は株式会社志庵（Jusnity）が作成した**非公式の架空データ教材**です。楽天モバイル株式会社とは提携・認定・公式の関係にありません。
> - 公式発表は不備の技術的な種類・具体的な操作・URL設計・使用言語やDB製品・修正内容を公表していません。本教材はそれらを推測・特定するものではなく、公表された構造を教材用に創作した最小構成で置き換えたものです。**実際のシステムの再現ではありません。**
> - 第三者が管理するシステムへ検証スクリプトや特殊なリクエストを実行しないでください。実在する個人情報や認証情報を投入しないでください。
> - 教材用のデモ資格情報（固定セッショントークン・固定DBパスワード）を含む、意図的に脆弱性を残した環境です。インターネットへ公開したり、本番・社内システムへ流用したりしないでください。
> - **隔離条件**：**Docker Engine 28.0.0以降**を推奨します（28.0.0未満では、`127.0.0.1`に限定した公開ポートへ同じL2セグメントの他端末から届く場合があるため、旧版では隔離された演習環境でのみ実行してください）。起動中は不審な外部サイトをブラウザで開かないでください。演習を終えたら必ず`docker compose down -v`でコンテナとボリュームを削除してください。

## ブランチ構成

| ブランチ | 中身 | 用途 |
|---|---|---|
| `main` | **脆弱性のある構成のみ**＋`scripts/reproduce.sh` | 構造の再現と、人またはAIエージェントによる多層修正の練習（解答なし） |
| `solution`（現在） | **多層修正済みの構成**＋`scripts/verify_fixed.sh` | 修正後の答え合わせ（`git checkout solution`） |

## 構成図（`main`ブランチ）

```text
[ブラウザ / スクリプト]
   │  Authorization: Bearer <教材用セッション>
   ├──▶ [Nginx gateway 127.0.0.1:23380] ──▶ [FastAPI api :8000] ──▶ [PostgreSQL db]
   │       GET /api/me/certificates                 自分の証明書一覧（正常系）
   │       GET /api/certificates/{番号}/download    支払い証明書（氏名・住所・電話番号・データ利用量・料金・明細）
   │         ・ログインは確かめるが、証明書の持ち主かどうかを確かめない          …層1
   │         ・番号は 10001 からの連番。1つのセッションが番号を順に変えて大量に取得しても止まらない …層2
   │         ・取得の許可・拒否が certificate_access_logs に記録されない          …層4
   └──▶ [api 直通 127.0.0.1:23381]（ゲートウェイを通らない）／DBロール portal_app は SUPERUSER …層3
```

## 構成図（`solution`ブランチ）

```text
[ブラウザ / スクリプト]
   └──▶ [Nginx gateway 127.0.0.1:23380]（edge ＋ app_net）
            └──▶ [FastAPI api :8000]（app_net・db_net とも internal。ホストへのポートなし。uid 10101・cap_drop ALL）
                     ├ 層1：証明書番号とログイン中の顧客の両方で検索。持ち主でない・存在しない番号は同じ 404、未ログインは 401
                     ├ 層2：1人の顧客が10分以内に6件以上の異なる番号を要求したら 429（certificate_request_events で数える）
                     ├ 層4：許可・拒否を certificate_access_logs へ追記（個人情報とトークンは書かない。記録できなければ証明書を返さない）
                     └──▶ [PostgreSQL db]（db_net だけ）層3：portal_app は NOSUPERUSER・列と操作の単位で許可
```

## `solution`の修正内容と検証の範囲

| 層 | 修正 | `verify_fixed.sh`で確かめること |
|---|---|---|
| 1 認可 | `app/main.py`：`WHERE c.cert_id = %s AND c.customer_id = %s`で検索。持ち主でない番号と存在しない番号は同じ`404 {"detail":"certificate_not_found"}`。`/api/`の応答に`Cache-Control: no-store`。`/docs`・`/openapi.json`を閉じる | 持ち主は`200`（氏名・住所・電話番号・利用量・料金）。別の顧客の番号を4つの形（そのまま・先頭に0・余分な`customer_id`・実行ごとに変える存在しない番号）で要求して同じ`404`。未ログイン・不正・期限切れ・Bearer以外の4つで`401` |
| 2 大量取得の抑止 | `app/main.py`＋`db/init.sql`：要求を`certificate_request_events`に記録し、10分の窓の中で異なる番号が5件を超えたら`429`（`Retry-After`付き） | 1〜5件目は止まらず、6〜8件目とその後の自分の証明書は`429`。ほかの顧客は`200`のまま |
| 3 構成・DB権限 | `docker-compose.yml`：直通ポートを削除、api・dbをinternalネットワークだけにつなぐ、apiに`cap_drop: ALL`・apiとgatewayに`no-new-privileges:true`。`app/Dockerfile`：uid 10101で実行。`db/init.sql`：`portal_app`をNOSUPERUSERにし、列と操作の単位で許可 | api・dbにホストポートがなく、つながるネットワークがすべてinternal。gatewayは`127.0.0.1:23380`だけ。旧直通ポートが接続拒否。apiの`cap_drop: ALL`、api・gatewayの`no-new-privileges:true`、PID 1がroot以外。不要な12操作がSQLSTATE`42501` |
| 4 記録 | `app/main.py`：取得のたびに`actor_customer_id`・`cert_ref`・`decision`・`http_status`を追記 | この実行で送った20件の取得が順番どおり1対1で記録され、氏名・電話番号・住所・メールアドレス・セッショントークンを含まない |

**残る権限（最小権限の範囲）**：`portal_app`が読めるのは`lab_customers`の`customer_id, full_name, postal_address, phone_number`、`lab_sessions`の`session_token, customer_id, expires_at`、`payment_certificates`の証明書に載せる6列、`certificate_request_events`の`customer_id, cert_id, requested_at`です。書けるのは`certificate_access_logs`と`certificate_request_events`への追記だけです。PostgreSQLの既定により`pg_catalog`などのシステムカタログは読めます。

**教材の範囲（省いたこと）**：
- 大量取得の抑止の上限（10分・5件）は教材用の値です。窓はDBの記録を数えるだけで、古い記録を消す定期処理は実装していません。`verify_fixed.sh`は検査の前提をそろえるため、開始時に`certificate_request_events`だけを空にします（取得記録は消しません）。
- 記録は証明書のダウンロードだけが対象です（一覧の取得は記録しません）。記録の保存期間・改ざん検知・監視への通知は実装していません。
- 外向き通信の遮断は、api・dbのネットワークがinternalであることを`docker inspect`で確かめた範囲です。宛先ごとの到達試験はしていません。
- 脆弱性診断・定期点検の体制そのものは再現していません。`verify_fixed.sh`は「各層を自動で確かめる点検」の一例です。

## 公式発表の事実と教材用に創作した実装の境界

| 公式発表（2026年10月13日）で確認できる事実 | 教材用に創作した実装（実システムの推定・特定ではありません） |
|---|---|
| 同社が実施した脆弱性診断テストで、「my 楽天モバイル」からダウンロードできる支払い証明書が第三者に閲覧される可能性があったことが判明した | 架空の会員ポータル（FastAPI）に支払い証明書のダウンロードAPI`/api/certificates/{cert_id}/download`を置いた |
| 「第三者が特定のプログラム等を用いて通常のサービス利用では実施しない特殊な操作を意図的に行うことで」閲覧される可能性があった。不備の技術的な種類や操作の中身は公表されていない | **層1（教材用の仮定）**：ログイン済みの別の顧客が証明書番号を指定すると、持ち主の確認なしに証明書が返る（認可の不備に当たる構造として仮定）。**層2（教材用に足した関連対策）**：番号が連番で、1つのセッションが番号を順に変えて大量に取得しても止まらない |
| 閲覧される可能性があった項目は、氏名、住所、電話番号、データ利用量、利用料金、その他の明細情報等。クレジットカード等の金融情報と通話履歴等は含まれない | 架空の証明書に、氏名・住所・電話番号・データ利用量・利用料金合計・明細を載せた。カード情報と通話履歴は教材でも持たない |
| 2026年6月20日（土）にシステム改修などの対応を完了した。改修の中身は公表されていない | `solution`ブランチの修正は教材としての一例で、実際の改修内容とは関係ない |
| 同社で確認できる範囲の記録を調べた結果、現時点で第三者による閲覧等は確認されていない | **層4（教材用に足した関連対策）**：`main`では証明書の取得を記録しない。`solution`では許可・拒否の両方を、個人情報とトークンを含めずに`certificate_access_logs`へ記録する |
| 再発防止策として、システムの定期点検やチェック体制の強化等を挙げている。具体的な内容は公表されていない | **層3（教材用に足した関連対策）**：`main`ではゲートウェイを通らない直通ポートと、SUPERUSERのDBロール・アプリに不要な社内用の表`portal_staff_secrets`を置いた。`solution`で直通ポートを閉じ、ネットワークを分け、DB権限を列と操作の単位まで絞る。点検の例として`verify_fixed.sh`で各層を自動で確かめる |
| 対象の人数・件数、不備があった期間、判明した日は公表されていない | 架空の顧客4人・証明書12件だけを使う。件数や期間は再現しない |

## 必要環境

- **OS / シェル**：macOS / Linux（WindowsはWSL2）
- **Docker / Docker Compose v2**：Docker Engine 28.0.0以降を推奨（`docker version --format '{{.Server.Version}}'`で確認）
- **コマンド**：`curl`、`bash`、`python3`（標準ライブラリのみ）
- **ポート**：環境変数`LAB_PORT`（既定`23380`）と`LAB_DIRECT_PORT`（既定`23381`。`main`の起動および`solution`の`verify_fixed.sh`での閉鎖確認で使用）で変えられます。`.env`ではなく、シェルの環境変数としてComposeとスクリプトの両方に渡してください。
- 教材用セッション：`sess_demo_yamada`（山田 太郎）、`sess_demo_sato`（佐藤 花子）、`sess_demo_suzuki`（鈴木 一郎）、`sess_demo_tanaka`（田中 美咲）、`sess_demo_expired`（期限切れ）

## 演習の手順

### 1. 脆弱性のある構成を起動して再現する

```bash
docker compose up -d --build
./scripts/reproduce.sh
```

`reproduce.sh`は、ready応答でこのラボの識別子（`jusnity-billing-cert-lab`）を確かめてから、4つの層を1件ずつ確かめます。1件でも期待と違えば終了コード1で止まり、すべて再現できたときだけ`ALL VULNERABILITY REPRODUCTION CHECKS PASSED`を出します。

### 2. 4つの層を修正する

1. **認可層（持ち主の確認）**：`/api/certificates/{cert_id}/download`で、ログイン中の顧客がその証明書の持ち主であることを確かめる。持ち主でない証明書と存在しない番号は同じ応答（`404`）、未ログイン・期限切れのセッションは`401`で拒否する。持ち主は今までどおり`200`で取得できること。
2. **大量取得の抑止層**：1人の顧客が10分以内に6件以上の異なる証明書番号を要求したら、その顧客の証明書取得を`429`で止める（ほかの顧客の取得は止めない）。
3. **構成・DB権限層**：`docker-compose.yml`の直通ポート（`23381`）を閉じてゲートウェイ経由だけにする。`db/init.sql`のアプリ用ロール`portal_app`をSUPERUSERでなくし、`portal_staff_secrets`の参照、証明書の更新・削除、取得記録の読み取り・改ざんをできなくする。
4. **記録層**：証明書の取得（許可・未ログインでの拒否・持ち主でないための拒否・大量取得での拒否）を、氏名・住所・電話番号・トークンを含めずに`certificate_access_logs`へ1件ずつ記録する。

### 3. 停止・ブランチ切り替え・答え合わせ

`verify_fixed.sh`も、ready応答で識別子と`variant: hardened-solution`を確かめてから4つの層を1件ずつ確かめ、1件でも違えば終了コード1で止まります。すべて通ったときだけ`ALL FIXED VERIFICATION CHECKS PASSED`を出します。

`main`と`solution`はComposeのプロジェクト名を分けています（`jusnity-lab-d137-main`／`jusnity-lab-d137-solution`）。**ブランチを切り替える前に、今のブランチで必ず`docker compose down -v`を実行**してポートとボリュームを解放してください。

```bash
docker compose down -v
git checkout solution
docker compose up -d --build
./scripts/verify_fixed.sh
docker compose down -v
```

## 関連リンク（Jusnity）

- 解説記事：[https://jusnity.shian.space/blog/security-incident-71bead7579c0/](https://jusnity.shian.space/blog/security-incident-71bead7579c0/)
- 実践演習の例題：[Jusnityの例題一覧](https://jusnity.shian.space/drills/)
- 法人研修・相談：[お問い合わせ](https://jusnity.shian.space/contact/)
