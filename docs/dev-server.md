# 開発用のサーバ（seed と Tailscale の HTTPS）

新しい機能（パスキー、Chrome 拡張など）を試すための、手元の開発用の serk-server。
`scripts/dev-server.sh` が、ビルド・起動・試す用のアカウントとデータの seed・Tailscale の HTTPS の設定までを行う。
パスキー（WebAuthn）と Chrome 拡張は HTTPS でないと動かないので、ほかの端末（Windows の Chrome、スマホ）からは
Tailscale の HTTPS の URL で開く。

試験運用のサーバとは DB も CLI の状態も分かれている。普段の CLI の状態（`~/.config/serk`）は使わない。

## 前提

- 「試してみる」の前提（README）と同じもの。加えて `curl`、`python3`（Tailscale の設定を読む）
- Tailscale にこの端末をつないであり、tailnet で HTTPS（MagicDNS と HTTPS の証明書）を有効にしてある
- `tailscale serve` を使える。operator でなければ、スクリプトはパスワードなしの `sudo` で実行し直す
  （sudo なしで使うには、`sudo tailscale set --operator=$USER` を 1 回実行する）

## 使い方

```sh
./scripts/dev-server.sh up       # ビルド → 起動 → Tailscale の serve → seed（済んでいれば飛ばす）
./scripts/dev-server.sh status   # 動いているか、URL、試す用のアカウント
./scripts/dev-server.sh down     # サーバを止め、このスクリプトが足した serve を外す
./scripts/dev-server.sh reset    # 止めて、DB と CLI の状態を消し、up し直す（seed も作り直す）
```

`up` はサーバを裏で起動して戻る。ログは開発用の場所の `server.log` にある。
WebUI や serk-server のコードを変えたら、`down` してから `up` する（`up` がビルドし直す）。

開く URL は `https://<host>.<tailnet>.ts.net:9185`（`<host>.<tailnet>.ts.net` はこの端末の Tailscale の名前）。
tailnet の中の端末からだけ開ける。インターネットには出さない（`tailscale funnel` は使わない）。

## 置き場所と設定

DB・CLI の状態・ログ・Secret Key は、リポジトリの外の `${XDG_STATE_HOME:-~/.local/state}/serk-dev/` に置く。
フォルダは 0700、Secret Key のファイルは 0600。

| 環境変数 | 既定 | 意味 |
|---|---|---|
| `SERK_DEV_DIR` | `${XDG_STATE_HOME:-~/.local/state}/serk-dev` | 開発用の場所 |
| `SERK_DEV_PORT` | `8185` | serk-server が `127.0.0.1` で待ち受けるポート |
| `SERK_DEV_HTTPS_PORT` | `9185` | tailnet に出す HTTPS のポート |
| `SERK_DEV_PUBLIC_URL` | （tailscale から作る） | 公開の URL を自分で決める |
| `SERK_DEV_TAILSCALE` | `1` | `0` なら Tailscale を使わず、`http://localhost:<ポート>` だけで開く |
| `SERK_KEY_HIERARCHY_V2` | `0` | `1` なら、serk-server で鍵の階層の版 2 への切り替えを受け付ける（ADR 0017 の 1） |
| `SERK_PASSKEY_UNLOCK` | `0` | `1` なら、serk-server でパスキーの PRF で開く操作を受け付ける（ADR 0017 の 2・4）。`SERK_KEY_HIERARCHY_V2` も要る |
| `SERK_PUBLIC_VAULT_WRAP` | `0` | `1` なら、serk-server で公開鍵ラップによる Vault の作成を受け付ける（ADR 0020）。`SERK_KEY_HIERARCHY_V2` も要る |

- `SERK_PUBLIC_URL`（パスキーのオリジン、ADR 0015 の 2-1）には、Tailscale の HTTPS の URL を入れて起動する。
  パスキーは、この URL で開いたときだけ使える（`http://127.0.0.1:8185` で開くとオリジンが合わない）
- `tailscale serve` は、HTTPS のポートが空いているときだけ足す。既存の serve の設定は変えない。
  ほかのものが使っていれば止まるので、`SERK_DEV_HTTPS_PORT` で別のポートを選ぶ
- `down` は、このスクリプトが足した serve（同じポートで同じ転送先のもの）だけを外す
- `SERK_KEY_HIERARCHY_V2`・`SERK_PASSKEY_UNLOCK`・`SERK_PUBLIC_VAULT_WRAP` は serk-server と同じ名前で、`up` が `1` か `0` にそろえて serk-server に渡す。`status` に、動いているサーバの値が出る。動いているサーバと違う値で `up` すると止まるので、変えるときは `down` してから `up` する（例 `SERK_KEY_HIERARCHY_V2=1 SERK_PASSKEY_UNLOCK=1 scripts/dev-server.sh up`）
- 同じ開発用の場所に、複数の作業ツリーから同時に `up`・`down`・`reset` しない（排他していないので、pid の記録が失われることがある）
- サーバが `down` を経ずに止まったときは、`SERK_DEV_HTTPS_PORT` を変える前に `down` する（変えて `up` すると、前のポートの serve が記録から外れ、`down` で外せなくなる。残ったら `tailscale serve --https=<ポート> off` で外す）

## 試す用のアカウントとデータ

アカウントはゼロ知識の登録なので、サーバの DB に直接は書かない。cargo の example
`crates/serk-cli/examples/dev_register.rs`（`serk register` と同じ処理を、端末の代わりに決まった答えで動かす。
配布する CLI には入らない）で登録し、Vault とアイテムは `serk` CLI で作る。

- メールアドレス：`dev@example.com`
- マスターパスワード：`serk-dev-password`
- Secret Key：登録のたびに作られ、開発用の場所の `secret-key` に保存される（`reset` で変わる）

| Vault | 印 | アイテム |
|---|---|---|
| `web` | | ログイン情報 `example.com`・`example.org`・`example.net`（ユーザー名・生成したパスワード・URL） |
| `dev` | | `api`（エンドポイントの URL・生成したトークン）、`db`（ユーザー名・生成したパスワード） |
| `prod` | 高機密 | `deploy-key`（ユーザー名・生成した秘密の値） |

この端末で CLI を試すときは、開発用の CLI の状態を指して使う。

```sh
export SERK_HOME="${XDG_STATE_HOME:-$HOME/.local/state}/serk-dev/cli"
serk vault list
serk read serk://dev/api/token
```

## ほかの端末から試す

- WebUI：tailnet の端末のブラウザで `https://<host>.<tailnet>.ts.net:9185` を開き、上のアカウントでログインする。
  パスキーの登録とログインは、この URL で開いたときに試せる
- Chrome 拡張：拡張のログインの画面で、サーバの URL に `https://<host>.<tailnet>.ts.net:9185` を入れる。
  拡張は、ログインのときにそのサーバの origin へのアクセスを求める（`optional_host_permissions` の `https://*/*`）ので、
  Chrome の許可の画面で「許可」を押す
