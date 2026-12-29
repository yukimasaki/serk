# serk-server をコンテナで動かす

リポジトリ直下の `Dockerfile` は、WebUI（`web/dist`）を埋め込んだ `serk-server` のイメージを作る。

```bash
git archive --format=tar HEAD | docker build -t serk-server -
```

`git archive` で、コミット済みのファイルだけをビルドに送る。チェックアウトに置いた DB・鍵・下書き（`web/public/` に置いたファイルは
WebUI としてそのまま配信される）をビルダーに送らないため。チェックアウトをそのままコンテキストにして（`docker build .`）ビルドしない。`.dockerignore` は、まちがえて渡したときの守り。

- ビルドの段で、`serk-wasm`・WebUI・第三者ライセンスの一覧（`server` のプロファイル）を作り、`serk-server` を release でビルドする
- 実行の段は `gcr.io/distroless/cc-debian12:nonroot`。シェルも `curl` も入らない。`nonroot`（uid 65532）で動く
- `docker stop` では SIGINT を送る（`STOPSIGNAL`）。serk-server は処理中の要求を終えてから止まる
- serk の `LICENSE` は `/usr/share/doc/serk/LICENSE`、第三者ライセンスの一覧は WebUI の `/THIRD-PARTY-NOTICES.txt`
- 遅い PC に置くときは、別の PC でビルドしてから `docker save serk-server | ssh <ホスト> docker load` で運べばよい

## 置き方

serk-server は TLS を終端しない。必ず TLS 終端プロキシ（リバースプロキシ、Cloudflare Tunnel など）の背後に置き、
コンテナのポートをホストや外へ直接公開しない。

```yaml
services:
  serk:
    image: serk-server
    container_name: serk
    restart: always
    # バインドマウントのフォルダの持ち主に合わせる（名前付きボリュームなら要らない）
    user: "1000:1000"
    volumes:
      - ./serk-data:/data
    environment:
      - SERK_BEHIND_TLS_PROXY=1
      - SERK_SIGNUPS_ALLOWED=false   # 登録は閉じて起動する（下の「登録は、既定では…」）
    networks:
      - proxy-net   # プロキシと同じネットワーク。ports は書かない

networks:
  proxy-net:
    external: true  # プロキシのコンテナも、このネットワークにつなぐ
```

バインドマウントのフォルダは、最初に起動する前に、`user` に書いた uid の持ち物で作っておく。
無いまま起動すると Docker が root の持ち物で作り、サーバが DB を作れずに止まる。

```bash
mkdir -m 700 serk-data
```

プロキシからは `http://serk:8080` に転送し、外には `https://serk.example.com` のように HTTPS で出す。

### プロキシで付けるもの

serk-server は、すべての応答に `Content-Security-Policy`（埋め込みの禁止 `frame-ancestors 'none'` を含む）・
`X-Content-Type-Options`・`Referrer-Policy`・`Permissions-Policy`・`X-Frame-Options` を付ける。プロキシでこれらを消したり
上書きしたりしない。TLS を知っているのはプロキシなので、次の 2 つはプロキシで付ける。

- **HSTS**：`Strict-Transport-Security: max-age=31536000; includeSubDomains`。一度 HTTPS で開いたブラウザが、以後 HTTP で
  つながないようにする（WebUI はブラウザの中で復号するので、平文の HTTP で画面を差し替えられると守れない）。
  同じドメインの下に HTTP だけのサービスがあるなら、`includeSubDomains` を外す
- **接続のタイムアウトと、要求を読み切ってから転送すること**：serk-server は要求を読む時間を区切らないので、
  ゆっくり送る接続がそのまま届くと、待ち受けを使い切られる。プロキシで、要求のヘッダーと本文を読む時間と、
  何も送らない接続を閉じるまでの時間を数十秒に絞り、本文を読み切ってから serk-server に転送する

Caddy の例：

```caddyfile
{
	servers {
		timeouts {
			read_header 10s
			read_body 30s
			idle 60s
		}
	}
}

serk.example.com {
	header Strict-Transport-Security "max-age=31536000; includeSubDomains"
	request_body {
		max_size 6MiB
	}
	reverse_proxy serk:8080 {
		request_buffers 7MiB
	}
}
```

Caddy の `read_header` と `read_body` は、ヘッダーと本文のそれぞれを読み切るまでの時間の上限になる。`reverse_proxy` は既定では
本文を受けながら転送するので、`request_buffers` で本文を読み切ってから送り、`request_body` の `max_size` でそれより大きい要求を
転送の前に断る。`request_buffers` は `max_size` より大きくする。同じ値にすると、長さの分からない本文（chunked）は、バッファが満ちた時点で終わりを確かめずに転送が始まり、上限を超える要求が serk-server に届く。

nginx の例（`server` の中）：

```nginx
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
client_header_timeout 10s;
client_body_timeout 30s;
keepalive_timeout 60s;
send_timeout 30s;
proxy_request_buffering on;   # 既定。本文を読み切ってから serk-server に送る
client_max_body_size 6m;      # 既定の 1m では、アイテムの更新やマスターパスワードの変更が 413 になる

location / {
	proxy_pass http://serk:8080;
	proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;   # 下の「送り元のアドレス」
}
```

nginx の `client_header_timeout`・`client_body_timeout` は、続けて読むあいだの無通信の時間の上限で、本文全体を読む時間の上限ではない。
少しずつ送り続ける接続は 30 秒を超えて nginx に残る。`proxy_request_buffering on`（既定）なら、その接続は nginx の中で止まり、
serk-server の待ち受けは使われない。nginx 自身の接続を守るには、`limit_conn` で接続元ごとの同時の接続の数を絞る。

本文の上限（Caddy の `max_size`、nginx の `client_max_body_size`）は、serk-server が受け付けるいちばん大きい本文より大きくする。
いちばん大きいのは、マスターパスワードの変更などで全 Vault の鍵をラップし直す要求（約 4.9 MiB。`api/account.rs` の
`SWITCH_BODY_LIMIT`）で、アイテムの更新（約 3 MiB。`api/items.rs` の `UPDATE_BODY_LIMIT`）がその次。小さくすると、それらの操作が
プロキシで 413 になる。

Cloudflare Tunnel で出すときは、Cloudflare の SSL/TLS の設定で HSTS を有効にする。

### 送り元のアドレス（`X-Forwarded-For`）

ログインは、送り元ごとに、同時に鍵を確かめる数（1）と、1 分あたりの失敗の数（30）を数え、超えたら 429 で断る。
登録は、送り元ごとに 1 時間に 10 回まで。招待制のサーバの無効な招待コードは、送り元ごとに 15 分に 10 回まで。1 つの送り元が失敗のログインを流し続けても、ほかの利用者のログインを
止めさせないため（#190）。

`SERK_BEHIND_TLS_PROXY=1` で、接続元が同じホストか私設網（ループバック・10/8・172.16/12・192.168/16・fc00::/7・
リンクローカル。コンテナのネットワークのプロキシ）のとき、送り元は `X-Forwarded-For` の**いちばん右の値**にする
（無ければ、接続元のアドレス）。それより左の値は、送り手が自由に書けるので使わない。そのため、次の条件でプロキシを置く。

- serk-server の前に置く TLS 終端プロキシは 1 台にし、そのプロキシが、自分への接続元を `X-Forwarded-For` の右に
  足すようにする（nginx の `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`、Caddy の
  `reverse_proxy` の既定）。足さないプロキシ（`option forwardfor` の無い HAProxy など）では、全員がプロキシの
  アドレス 1 つに数えられる
- プロキシを 2 段に重ねる（CDN の後ろに nginx など）と、いちばん右は手前のプロキシのアドレスになり、全員が 1 つの
  送り元に数えられる。その場合は、手前のプロキシで `X-Forwarded-For` を、利用者のアドレス 1 つに書き換えてから渡す
- serk-server のポートを、プロキシを通さずに届く場所へ出さない

IPv6 の送り元は、/56 をまとめて 1 つに数える。多くのアドレスを使い分ける相手（ボットネットなど）は、送り元ごとの
制限では止まらないので、プロキシや CDN の制限と組み合わせる。

## 設定（環境変数）

| 変数 | イメージの既定 | 意味 |
|---|---|---|
| `SERK_BIND` | `0.0.0.0:8080` | 待ち受けのアドレス |
| `SERK_BEHIND_TLS_PROXY` | （無し） | `1` で、ループバック以外での待ち受けを許す。**イメージには入れていない。** 付けないと起動しない（平文の HTTP で外へ公開する事故を防ぐため） |
| `SERK_DATABASE_URL` | `sqlite:///data/serk.db?mode=rwc` | DB。`/data` をボリュームにする |
| `SERK_MAX_CONCURRENT_KDF` | `4` | 登録・ログインの鍵の検証（Argon2id）を同時に計算する数。コアの少ない PC では下げる |
| `SERK_KDF_MEMORY_BUDGET_MIB` | `1024` | 鍵の検証の作業領域に使ってよいメモリの合計 |
| `SERK_KDF_TARGET` | （無し） | 鍵導出の第 2 段の目標のコスト（ADR 0012） |
| `SERK_ITEM_REVISION_LIMIT` | `20` | アイテムごとの履歴の世代数 |
| `SERK_TRASH_RETENTION_DAYS` | `30` | ゴミ箱の保持日数（`0` で自動削除しない） |
| `SERK_ACCOUNT_ITEM_LIMIT` | `100000` | アカウントごとのアイテムの数の上限（ゴミ箱のものを含む。`0` で上限なし）。超えると 409 `item_limit_exceeded`（ADR 0008 の 2.1） |
| `SERK_ACCOUNT_STORAGE_LIMIT_MIB` | `1024` | アカウントごとに保存できる暗号文の大きさの上限（MiB。Vault・アイテム・ゴミ箱・履歴の合計。`0` で上限なし）。超えると 409 `storage_limit_exceeded`（ADR 0008 の 2.1） |
| `SERK_TOMBSTONE_RETENTION_DAYS` | `90` | 差分同期の削除記録の保持日数 |
| `SERK_SIGNUPS_ALLOWED` | `true` | `false` で、アカウントの登録（`/api/v1/auth/register` と `/api/v1/auth/registration-params`）を 403 `registration_closed` で断る。`invite` で、招待コードを持つ人だけを登録させる（下の「招待制」）。登録済みのアカウントのログインは変わらない |
| `SERK_KEY_HIERARCHY_V2` | （無し） | `1` で、鍵の階層の版 2（Account Key を挟む形。ADR 0017 の 1）への切り替えを受け付ける。パスキーの PRF で開く操作の前提でもある。**有効にする前の条件**：このサーバを使うすべてのクライアント（CLI・WebUI・Chrome 拡張）を、版 2 を読める版に上げておく（版 2 に切り替わったアカウントは、古いクライアントでは開けない）。Account Key の作り直し（ADR 0019）が入ったサーバであること |
| `SERK_PASSKEY_UNLOCK` | （無し） | `1` で、パスキーの PRF で開く操作（パスキーごとの PRF の有効化と、パスキーだけのログイン。ADR 0017 の 2・4）を受け付ける。**有効にする前の条件**：`SERK_KEY_HIERARCHY_V2` も有効にする。同じ DB を使うすべてのサーバのプロセスを、この設定を知る版に上げておく（古い版のサーバは、パスキーだけで始めたセッションに、マスターパスワードの確かめを求められない）。無効に戻すと、新しいパスキーだけのログインは断るが、置いた PRF のラップと始めたセッションは残る |
| `RUST_LOG` | `info` | ログの量 |

公開する URL は、サーバには設定しない。WebUI は開いたページと同じオリジンの API を使い、CLI は `serk` の設定で
サーバの URL（例 `https://serk.example.com`）を持つ。

**登録は、既定では誰にでも開いている。** 開いたまま外へ公開すると、URL を知っている人なら誰でもアカウントを作れ、
あとで登録を閉じても、作られたアカウントはログインできる。外へ公開するサーバは、次の順で動かす。

1. `SERK_SIGNUPS_ALLOWED=false` で起動してから、プロキシで外へ公開する
2. 使う人のアカウントを作るときだけ、`true` にしてコンテナを作り直す（できればプロキシで接続元も絞る）
3. 登録が済んだらすぐ `false` に戻し、`/api/v1/auth/registration-params` が 403 `registration_closed` を返すことを確かめる
4. DB の `users` テーブルに、作ったアカウントだけがあることを確かめる

### 招待制

`SERK_SIGNUPS_ALLOWED=invite` で起動すると、招待コードを持つ人だけが登録できる（ADR 0016 の 1-2）。コードは、
動いているコンテナでサブコマンドを打って発行する（DB に直接書く。サーバを止めなくてよい）。

```bash
docker exec serk serk-server invite create --email user@example.com --expires 7d   # コードはこのときに一度だけ出る
docker exec serk serk-server invite list
docker exec serk serk-server invite revoke <ID>
```

- `--email` を付けると、そのメールアドレスでだけ使える。付けなければ誰でも 1 回だけ使える
- コードは SHA-256 だけを DB に置く。使ったコードは使い回せない
- 無効なコードは、送り元ごとに 15 分に 10 回まで（超えたら 429）。送り元の取り方は「送り元のアドレス」の節と同じ

## データとバックアップ

データは `/data/serk.db`（SQLite、WAL、0600）1 つだけ。サーバ固有の秘密も DB に入るので、DB を失うとサーバは戻せない。

- サーバを止めずに一貫した写しを取るには、SQLite のオンラインバックアップを使う。イメージには `sqlite3` が無いので、
  `sqlite3` の入った使い捨てのコンテナに、動いているコンテナと同じボリュームを `--volumes-from` でつなぎ、同じ uid で動かす。
  DB が無ければ止める（`sqlite3` が空の DB を作って成功したことにしないため）。`.backup` の写しは元の DB の 0600 を引き継がないので、`umask 077` で作る。
  書き出し先は、毎回、その uid だけが書ける新しいフォルダにする（前の写しやフォルダの権限を引き継がないため）

  ```bash
  # --volumes-from には動いているコンテナ（上の例の container_name: serk）を、--user には compose の user と同じ数値の uid:gid を渡す
  # （名前付きボリュームで user を書いていなければ、イメージの nonroot の 65532:65532）
  docker run --rm --volumes-from serk --user 1000:1000 -v "<その uid だけが書ける新しいフォルダ>:/backup" \
    <sqlite3 の入ったイメージ> sh -c 'test -s /data/serk.db && umask 077 && sqlite3 /data/serk.db ".backup /backup/serk.db"'
  ```
- 上の `/data/serk.db` は、`SERK_DATABASE_URL` が既定のときの DB。変えたときは、その接続先のファイルを指定する
- 写しには、ログインの検証子とサーバ固有の秘密が入る。暗号化してから外へ出す
- 戻すときは、次の「バックアップから復元する」の順で行う。DB を置き換えて起動するだけでは、締め出した端末がまた使えるようになる

## バックアップから復元する

復元すると、DB の中身はすべてバックアップの時点に戻る。あとで失効させたセッションも戻るので、起動する前に、すべてのセッションを失効させる（ADR 0007 の 2-2）。全員がログインし直しになる。

例は、上の「置き方」の compose（サービス名 `serk`、`./serk-data` のバインドマウント、uid 1000）のもの。DB の場所（`SERK_DATABASE_URL`）や uid を変えているときは読み替える（名前付きボリュームで `user` を書いていなければ 65532:65532）。

- **途中のコマンドが失敗したら、直すまで次へ進まない**
- 前の版に戻すために復元するときは、先に下の「前の版に戻す」を読む
- バックアップのあとにマスターパスワードを変えた利用者は、前のマスターパスワードか、バックアップの時点で有効だった復旧キーが無いと、復元のあとに入れない。分かっていれば、復元の前に確かめてもらう

1. サーバを止める。同じ DB を使う serk-server のプロセスがほかにもあれば、すべて止める

   ```bash
   docker compose stop serk
   ```
2. 今の DB を、`serk.db-wal`・`serk.db-shm` ごと別のフォルダへ移す。この 2 つを残したまま `serk.db` だけを置き換えると、DB が壊れるおそれがある。**4 のあとに消してもいけない**（失効の書き込みが `serk.db-wal` に残っていると、いっしょに消える）

   ```bash
   sudo mkdir -m 700 serk-data.before && sudo sh -c 'mv serk-data/serk.db* serk-data.before/'
   ```

   `serk-data.before` がもうあれば、前の復元で移した DB なので、上書きせずに別の名前のフォルダを使う
3. バックアップの写し（復号したもの）を、コンテナの実行の uid の持ち物で、0600 にして置く

   ```bash
   sudo install -m 600 -o 1000 -g 1000 <バックアップの serk.db> serk-data/serk.db
   ```
4. **起動する前に**、すべてのセッションを失効させる。止めたコンテナでは `docker exec` を使えないので、同じ設定の使い捨てのコンテナで実行する

   ```bash
   docker compose run --rm serk session revoke-all
   ```

   - 「DB の migration が、このバイナリと合いません」で止まったら、バックアップを取った版とイメージの版が違う。バックアップのほうが古く、今のイメージの版で使い続けるなら、`--apply-migrations` を付けて実行し直す（足りない migration を先に当てる）。**前の版に戻すときは付けない。** 当てると、前の版では起動しなくなる
   - 端末の無い所（スクリプトなど）から実行するときは、`docker compose run --rm -T serk session revoke-all --yes`
   - 「失効させたセッション」の行が出て、終了コードが 0 なら済んでいる。取りやめと失敗は、どちらも 1。**1 のまま起動しない**
5. 起動する

   ```bash
   docker compose up -d serk
   ```
6. 利用者に、次の見直しを案内する。これらも復元の時点に戻っていて、4 では無効にならない
   - パスキー：一覧を開き、バックアップのあとに削除したものが戻っていれば、もう一度削除する。あとで登録したものは消えているので、使うなら登録し直す
   - マスターパスワード：バックアップのあとに変えていれば、前のものに戻っている。前のものでログインして、もう一度変える
   - 復旧コードと復旧キー：使ったものや、作り直す前のものが、また使える。どちらも作り直す
   - 署名鍵：バックアップのあとに失効させたものがあれば、また使えるように戻っている。下の WebUI の確認が済んだら、**CLI の `serk purge` と拡張より先に**、復元の前まで使っていた端末で `serk account restore-vault-creators` を流し、復元の前の署名鍵の一覧に戻す。手順は [サーバを復元したあとに失効し直す](agents/creator-key-revocation.md#サーバを復元したあとに失効し直す) にある
   - 「確かめたものより古くなっています」「前回の確認より古くなっています」「巻き戻しの疑い」と出て止まったとき：バックアップのあとに鍵やアイテムを変えた端末では、復元がサーバによる巻き戻しと見分けられないので止まる（ADR 0019 の 7-1）。**復元したことを運用者に確かめてから**、端末ごとに、WebUI、CLI、Chrome 拡張の順に行う
     - WebUI：止まった画面の［サーバの復元を確認］を開き、復元したことを確認したチェックと、復元した時点のマスターパスワードを入れて、［復元を確認］を押す。ブラウザごとに行う。鍵の再生成やローテーションの案内が出たら、それも行う
     - WebUI か Chrome 拡張に「失効した署名鍵が、サーバで有効に戻っています」と出たとき：復元のあとに署名鍵の登録や失効が進み、前に失効させた署名鍵が使える状態に戻っている。Windows Hello で作った Vault は開かない。先に上の `serk account restore-vault-creators` を流す。WebUI は次の同期、拡張はログインし直すと、復元を確認しなくても開く
     - WebUI か Chrome 拡張に「失効した署名鍵 … 個が、有効に戻っています」と出たとき：復元を確認して使える状態だが、失効が取り消されている。上の `serk account restore-vault-creators` を流す。使える端末が無ければ、その手順の「一覧の写しが無いとき」で失効し直す。失効し直すと、WebUI は次の同期、拡張はログインし直すと表示が消える
     - CLI：上の「署名鍵」を先に済ませる（`serk purge` は、一覧を戻すのに使う写しも消す）。それでも止まるなら、`serk purge` のあと、`serk login --server <サーバの URL>` でログインし直す（`--no-agent` などは、前と同じものを付ける）。Secret Key も要る。`serk logout` では直らない。`serk purge` は、巻き戻しを見つけるための記録も消すので、復元のとき以外は使わない。常駐エージェントに預けた鍵も消えるので、ログインのあと、使う Vault ごとに `serk agent deposit-vault <Vault ID>` で預け直す
       - Windows Hello で作った Vault だけのアカウントで、`serk login` が「サーバの署名鍵一覧（版 …）が、この端末の確認値（版 …）より古くなっています」（前の版では「復号に失敗しました」）で止まったとき：バックアップのあとに署名鍵を登録か失効した。上の `serk account restore-vault-creators` で戻る。戻したあと、Chrome 拡張機能が止まっていれば［チェックポイントを登録し直す］→ 再解錠で `:c:` 記録が一括更新される。「この端末に復元の前の署名鍵一覧がないため、戻せません」と出て、失効させた署名鍵も無ければ、**心当たりのある Vault だけ**を WebUI で鍵をローテーションし（ローテーションすると、だれが作ったかを見分けられなくなる）、もう一度ログインする
     - Chrome 拡張（マスターパスワードでロックを解除する形）：ログインし直しになっていれば、復元した時点のマスターパスワードでログインする。止まったら、［サーバの復元を確認］を開き、復元したことを確認したチェックと、復元した時点のマスターパスワードを入れて、［復元を確認］を押す。鍵の再生成やローテーションの案内が出たら、WebUI で行う
     - Chrome 拡張（Windows Hello でロックを解除する形）：復元した時点のマスターパスワードでログインし、Windows Hello でロックを解除する。［サーバの復元を確認］が出たら開き、復元したことを確認したチェック、復元した時点のマスターパスワード、Secret Key を入れて、［復元を確認］を押し、Windows Hello で承認する。鍵の再生成の案内が出たら、WebUI で行う
       - 「鍵導出のコストが、今の値より低くなっています」と出てログインできないとき、または「パスキーの承認でログインしているため、復元を確認できません」と出たとき：拡張でログアウトし、マスターパスワードでログインし直す
       - 「WSL で serk unlock を実行してください」と出たとき：バックアップの時点の鍵を、その PC に預けていない。`serk agent deposit-vault <Vault ID>` を流し、WebUI で承認してから、もう一度行う。「署名鍵の確認値が、この端末の控えと一致しません」で断られたら、次の項目に進む
       - 「サーバの署名鍵の一覧が古くなっています」と出たとき（`CREATOR_REGISTRY_OLDER`）：バックアップのあとに署名鍵を登録か失効した。常駐サービスは控えより古い一覧を受け付けないので、拡張機能の［チェックポイントを登録し直す］でも戻らない（再登録ボタンは出ない）。先に上の `serk account restore-vault-creators` を流してサーバの一覧を常駐サービスの控えまで進める。そのあとは、Chrome 拡張機能の［チェックポイントを登録し直す］→ 再解錠の 1 回で全 `:c:` 記録が新しい版と 3 状態へ一括更新され、有効な署名鍵の Vault は Vault ごとの預け直しなしで候補に戻る（ADR 0020・ADR 0014 の 9-2）。`serk agent pair-web --replace` 前に作られた `:c:` 記録や、バックアップの時点の世代の鍵を預けていない場合（上の「WSL で serk unlock を実行してください」）は、拡張画面だけでは戻らず、`serk agent deposit-vault <Vault ID>` での再投入が必要である
       - 「鍵の形式が古いデータに戻っています」と出たとき：先に WebUI にログインし、止まったら復元を確認する。サーバが版 2 への切り替えを受け付ける設定（`SERK_KEY_HIERARCHY_V2`）なら、鍵の形式が新しくなるので、もう一度行う。無効にしていれば、先に有効にする
       - 鍵を預けるときに「この Vault の別の鍵が、この端末に残っています」と出たとき：復元の前にローテーションした鍵とぶつかっている。`serk agent forget --vault <Vault ID>` でその Vault の鍵を消してから、預け直す
7. 招待制なら、`docker exec serk serk-server invite list` で未使用の招待を確かめ、要らないものを `invite revoke` で取り消す。使った招待や取り消した招待も、期限内なら未使用に戻っている
8. 復元を確かめたら、2 の `serk-data.before` と、3 の復号した写しを消す（ログインの検証子とサーバ固有の秘密が入っている）

## 版を上げる

新しい版の serk-server は、起動したときに DB の migration を当てる。当てる前に、同じ DB を使う serk-server のプロセスをすべて止める。

1. DB のバックアップを取る（上の「データとバックアップ」）
2. 同じ DB を使う serk-server のプロセスを、すべて止める
3. 新しい版を 1 つだけ起動し、migration が当たってから、ほかのプロセスを新しい版で起動する

止めずに 1 つずつ入れ替えると、旧い版のプロセスが新しい版の DB に書き込む。例えば migration 0012（アカウントごとの保存の上限、ADR 0008 の 2.1）のあとに旧い版が書くと、上限を照らさずに保存し、ローテーションの一時保存の量を多く数えたまま残す（空きがあっても `staging_limit_exceeded` で断る）。

migration 0023 より前の版の WebUI で設定したパスキーのロック解除と復旧キーは、古い形式（ADR 0017 の 1 の v1）なので、v1 を読まない版に上げると使えない。上げる前に、利用者がマスターパスワードと Secret Key でログインできることを確かめる。**マスターパスワードを忘れていて、v1 の復旧キーだけが残っているときは、上げる前に復旧を済ませる。** 上げたあとは、マスターパスワードでログインし、設定でロック解除を再設定し、復旧キーを作り直す。

### 前の版に戻す

前の版の serk-server は、新しい版の migration が当たった DB では起動しない。前の版に戻すには、上の 1 のバックアップも戻す（バックアップのあとの変更は失われる）。

1. 戻す先の版に `session revoke-all` があるかを確かめる（`docker run --rm <戻す先のイメージ> session --help`）。**無ければ、その版には戻さず、新しい版のまま直す。** 失効させられないので、バックアップのあとに締め出した端末がまた使える
2. compose の `image` を、戻す先の版にする
3. 「バックアップから復元する」の 1 から順に行う。`--apply-migrations` は付けない

**migration 0023（パスキーと復旧キーのラップの新しい形式、ADR 0017 の 1）を含む版は、とくに戻しにくい。** 更新のあとに WebUI で設定し直したパスキーのロック解除と、作り直した復旧キーは、前の版の WebUI では使えない（マスターパスワードは使える）。バックアップを戻すと、更新のあとに作り直した復旧キーは無効で、前の復旧キーが有効に戻る。更新の前に必ず 1 のバックアップを取り、更新のあと、開いたままの WebUI のタブを読み込み直してもらう。
