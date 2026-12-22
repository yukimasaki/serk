# 0015. ログインの 2 つ目の要素にパスキー（WebAuthn）を足す

- 状態: 決定
- 日付: 2026-12-10
- 関連: [ADR 0003](0003-zero-knowledge-crypto-and-key-derivation.md)、[ADR 0007](0007-server-auth-derived-auth-key.md)、[ADR 0012](0012-kdf-cost-upgrade-on-login.md)、[ADR 0014](0014-browser-extension-scope-and-threat-model.md)、#154

## 背景

serk のログインは、マスターパスワードと Secret Key から導いた Auth Key をサーバに送り、サーバが検証子と照らす形だけで成り立っている（ADR 0007）。サーバをインターネットに公開すると、メールアドレス・マスターパスワード・Secret Key がそろえば、どこからでもセッションを始められる。データは端末の側で暗号化しているので（ADR 0003）、セッションを取られてもすぐには中身を読めない。それでも、セッションがあれば次のことができる。

- Vault とアイテムの削除（復号鍵が無くても通る）、同期の妨害
- 暗号文の一式の取得（オフラインでの総当たりの材料。ただし Secret Key が無ければ現実的でない）
- 拡張用のセッションの発行、ほかの端末のセッションの失効

ADR 0007 の 3 は、2FA（TOTP・WebAuthn / Passkey）を後から重ねられる形にするとしていた。#154 で、パスキー（WebAuthn）による 2 つ目の確かめを足す。#154 の合格ラインは次のとおり。

- パスキーを登録したアカウントは、パスキーで確かめないと WebUI・CLI・Chrome 拡張のどれからもログインできない
- WebUI でパスキーを登録・削除できる（Windows Hello、スマホ、セキュリティキー）
- パスキーを無くしたときに使う復旧コードを、登録のときに一度だけ出す
- CLI と Chrome 拡張のログインでも、パスキーを求める（CLI はブラウザでの確かめに回す形でよい）

## 決定

### 1. パスキーは認証だけに使い、鍵の導出には使わない

- パスキーは、Auth Key によるログイン（ADR 0007）の**後に**求める 2 つ目の要素とする。Auth Key のログインを置き換えない（パスワードレスにはしない）
- パスキーは、Master Key・Auth Key・Vault Key のどれの導出にも関わらない。鍵の階層（ADR 0003 の 3、ADR 0012 の 1）は変えない。パスキーを無くしても、マスターパスワードと Secret Key があればデータは失われない（ログインには復旧コードが要る。5）
- サーバに置くのは、公開鍵・クレデンシャル ID・署名の回数などの認証のメタデータだけで、平文も鍵も受け取らない。ゼロ知識の境界は変わらない
- パスキーを 1 つ以上登録したアカウントだけに 2 つ目の要素を求める。登録していないアカウントのログインは今のまま（任意の 2FA）。サーバ全体で必須にする設定は「今後」に置く

### 2. ログインの流れ（2 段のログイン）

```text
クライアント                              サーバ
  │ POST /auth/login（email, auth_key）       │
  │──────────────────────────────────────────▶│ Auth Key を照らす（今と同じ）
  │                                          │ パスキーが無い → 200 トークン（今と同じ）
  │◀──────────────────────────────────────────│ パスキーがある → 202 保留中のログイン
  │  pending_login_id, poll_secret,           │   （トークンは出さない）
  │  user_code, verification_uri, expires_at  │
  │                                          │
  ├─ WebUI：その場でパスキー（3-1）
  ├─ CLI・拡張：WebUI の承認の画面に回す（3-2）
  └─ どれからでも：復旧コード（5）
```

- `POST /auth/login` は、Auth Key が合っていてパスキーを登録したアカウントなら、`202 Accepted` で保留中のログインを返す。本文は `{ "status": "second_factor_required", "pending_login_id", "poll_secret", "user_code", "verification_uri", "verification_uri_complete", "expires_at", "interval" }`。`poll_secret` は秘密の値なので、応答は `SecretJsonResponse` で返す
- 202 を返すのは Auth Key が合ったときだけなので、応答の違いからアカウントの有無は分からない（Auth Key を知っている人にしか違いが見えない）。Auth Key が違うときの処理（401、処理時間をそろえること、ADR 0012 の 2-1）は変えない
- 保留中のログインは 10 分で切れ、1 回だけ使える。`poll_secret` はログインした端末だけが持ち、URL にも承認の画面にも出さない。トークンを受け取れるのは `poll_secret` を出した端末だけ
- 保留中のログインには、ログインの要求の `device_name` と、セッションの種類（今は `full` だけ。拡張用のセッションは今どおり、普通のセッションから発行する）を記録する
- 端末の名前（`device_name`）は、承認の画面に出るので、保存する前にサーバがそろえる（#221）。制御文字（Unicode の Cc）と書式文字（Cf。U+202E などの双方向の制御、ゼロ幅の文字）を取り除き、前後の空白を削り、100 文字に切り、切ったあとの末尾の空白を削る。空なら既定の名前（「不明な端末」）にする。断らない（400 にしない）。そろえる前に保存した名前のために、WebUI の表示も同じ規則で通す（`web/src/lib/deviceName.ts`）。端末の名前を受け取る API を足すときも、同じ関数（`normalize_device_name`）を通す
- 2 つ目の要素を通ったら、今の `login` と同じ形でセッションを作り、トークンを返す。保留中のログインの行は消す

#### 2-1. WebAuthn の RP ID とオリジン

- RP ID はサーバの公開名（例 `serk.example.com`）にし、受け付けるオリジンは WebUI のオリジン（例 `https://serk.example.com`）だけにする
- サーバに設定を足す。`SERK_PUBLIC_URL`（WebUI の公開の URL。オリジンと `verification_uri` に使う）と、`SERK_WEBAUTHN_RP_ID`（任意。既定は `SERK_PUBLIC_URL` のホスト名。サブドメインを変えても使えるよう、親のドメイン `example.com` を指定できる）
- ループバックで待ち受けていて `SERK_PUBLIC_URL` が無ければ、`http://localhost:<ポート>` と RP ID `localhost` を既定にする（WebAuthn は `localhost` を安全なコンテキストとして扱う）。`SERK_BEHIND_TLS_PROXY` が有効で `SERK_PUBLIC_URL` が無ければ、パスキーの登録を `503 passkey_not_configured` で断る。既に登録したアカウントのログインは、復旧コード（5）でだけ通る
- RP ID を変えると、登録したパスキーはすべて使えなくなる（パスキーは RP ID に結び付く）。運用の文書に、公開名を決めてから登録するよう書く。変えてしまったら、復旧コードでログインして登録し直す
- 拡張のオリジン（`chrome-extension://<拡張の ID>`）と CLI は、受け付けるオリジンに入れない（3-2）

### 3. どこでパスキーを確かめるか

#### 3-1. WebUI：その場で確かめる

WebUI は、202 を受けたら `POST /auth/login/passkey/options`（`pending_login_id`、`poll_secret`）で要求のオプション（challenge と、そのアカウントのクレデンシャルの `allowCredentials`）を取り、`navigator.credentials.get()` を呼ぶ。結果を `POST /auth/login/passkey`（`pending_login_id`、`poll_secret`、アサーション）に送り、トークンを受け取る。

#### 3-2. CLI と Chrome 拡張：WebUI の承認の画面に回す

CLI と拡張は、自分ではパスキーを呼ばず、WebUI の承認の画面でパスキーを確かめてもらう。形は OAuth のデバイス認可（[RFC 8628](https://www.rfc-editor.org/rfc/rfc8628)）にならう。

1. 端末は `user_code`（8 文字、`ABCD-EFGH` の形）と `verification_uri`（`https://serk.example.com/login/approve`）を出す。CLI は画面に出し、開けるならブラウザで `verification_uri_complete`（コードを URL のフラグメント `#code=ABCD-EFGH` に入れた URL。フラグメントはサーバのログやリファラーに残らない）を開く。拡張は新しいタブで開く
2. WebUI の承認の画面は、ログインしていなくても開ける。`POST /auth/login/approvals/lookup`（`user_code`）で、保留中のログインの端末の名前・始めた時刻と、パスキーの要求のオプション、承認と拒否に使う操作用のトークン（`approval_token`。照会のたびに作り直す）を受け取る
3. 画面は、端末の名前と `user_code` を大きく出し、「端末に出ているコードと同じか」を確かめさせてから、パスキーを求める。結果を `POST /auth/login/approvals/approve`（`approval_token`、アサーション）に送ると、保留中のログインが「承認済み」になる。［拒否］は `POST /auth/login/approvals/deny`（`approval_token`）で、保留中のログインを消す。承認と拒否を 40 ビットの `user_code` ではなく 256 ビットの `approval_token` で受けるので、照会の回数の制限に達していても、照会に通った画面の操作は止めない。パスキーの確かめに失敗しても `approval_token` は残り、`POST /auth/login/approvals/options`（`approval_token`）で challenge を取り直して再試行するか、拒否できる
4. 端末は `POST /auth/login/poll`（`pending_login_id`、`poll_secret`）を `interval` 秒（既定 3 秒）おきに呼ぶ。承認されるまでは `202`、承認されたら `200` でトークン、切れた・拒否されたら `410`。間隔より早く呼んだら `429 slow_down`

候補を比べた。

| 案 | CLI | 拡張 | 決め手 |
|---|---|---|---|
| **A. WebUI の承認の画面に回す（デバイス認可の形）** | 画面にコードと URL を出し、ポーリングする。WSL・SSH の先でも、別の端末のブラウザで承認できる | 新しいタブで WebUI を開き、service worker がポーリングする | 受け付けるオリジンが WebUI の 1 つで済む。サーバの仕組みが CLI と拡張で 1 つ |
| B. ループバックへのリダイレクト | `127.0.0.1` の空きポートで待ち、WebUI がそこへ戻す | 使えない | WSL のネットワークの設定や SSH の先では、ブラウザから届かないことがある |
| C. 拡張がその場で WebAuthn を呼ぶ（RP ID はサーバの公開名） | — | 拡張のページから `navigator.credentials.get()` | 拡張のページのオリジンは `chrome-extension://<ID>` で、Web の RP ID を名乗れるかは Chrome の扱いに依る。確かめていない |
| D. 拡張専用のパスキー（RP ID は拡張の ID） | — | 拡張の ID を RP ID にして登録する | 拡張を入れるたびに、別のパスキーの登録が要る。拡張の ID は入れ方（ストア、開発用）で変わる |
| E. CLI がネイティブの API（Windows の WebAuthn API、libfido2）を呼ぶ | 常駐エージェントや libfido2 を通す | — | OS ごとの実装が要る。WSL の CLI からは常駐エージェントの API を増やすことになる |

**A を採る。** B は WSL と SSH の先で壊れやすく、拡張には使えない。C は Chrome の挙動を確かめないと採れず、確かめても拡張と WebUI でオリジンが 2 つになる。D と E は登録や実装が増える。A は、承認の画面を 1 つ作れば CLI と拡張の両方に使え、パスキーの呼び出しを WebUI の 1 か所に集められる。

A の弱いところと、その手当て。

- **承認の画面のフィッシング**：Auth Key を知った攻撃者が、自分の端末で始めたログインの `verification_uri_complete` を利用者に送り、承認させるおそれがある（RFC 8628 の 5.4 と同じ）。承認の画面に端末の名前・始めた時刻を出し、端末に出ているコードと同じかを確かめさせる。それでも残る危険として 7 に書く。攻撃者は先に Auth Key（マスターパスワードと Secret Key）を手に入れている必要がある
- **`user_code` の推測**：`user_code` は 40 ビット（Crockford の base32 で 8 文字）で、10 分で切れる。当てても見えるのは端末の名前と時刻だけで、承認にはそのアカウントのパスキーが要る。`lookup` は、送り元ごととサーバ全体の両方で失敗の回数を数えて絞る（4）
- **拡張の service worker が止まる**：承認を待つあいだ、導出した鍵（第 1 段）と保留中のログインは service worker のメモリにだけ置く。問い合わせのたびに拡張の API（`chrome.storage.session` の印）を呼び、問い合わせの間隔を 25 秒までにして、ポップアップを閉じても止めさせない。それでも止まったら、鍵を持ち越せないので取りやめ、起き直したときに「もう一度ログインしてください」と知らせる（保留中のログインはサーバで期限切れになる）。`poll_secret` は保存場所に置かない

ADR 0014 の「つなぐ形」（常駐エージェントにつなぐ）でも、拡張でのログインは同じ形で 2 つ目の要素を求める。ADR 0014 の未決の 1（拡張でのログインを無くすか）は、この ADR では決めない。

### 4. 総当たりの制限、セッション、リフレッシュ

**Auth Key の失敗**：今の `LoginLimiter`（メールアドレスごと、5 回の失敗で 60 秒）をそのまま使う。リセットは、Auth Key が合った時点ではなく、トークンを出した時点に移す。

**2 つ目の要素の失敗**：

- 保留中のログインごとに、パスキーの検証と復旧コードの失敗を合わせて 5 回までにする。超えたら、その保留中のログインを消す
- アカウントごとに、2 つ目の要素の失敗を数える（10 回で 15 分）。ロックのあいだは、Auth Key が合っても保留中のログインを作らず `429` を返す。復旧コードは 80 ビットあるので推測はできないが、総当たりの試みを早く止める
- 保留中のログインは、アカウントごとに 5 件まで持つ。超えたら古いものから消す
- `POST /auth/login/approvals/lookup` の失敗（無い `user_code`）は、送り元ごと（1 分に 20 回）と、サーバ全体（1 分に 1000 回）の両方で数えて絞る。超えたら `429`。送り元ごとの枠を先に取るので、1 つの送り元が無効な照会を続けても、サーバ全体の枠を使い切ってほかの利用者の承認を止めることはできない（#193）。送り元の取り方は #190（`docs/server-container.md`）と同じ。送り元が取れないとき（接続元を付けない起動）は、サーバ全体の枠だけで数える
- `POST /auth/login/poll` は、保留中のログインごとに `interval` より短い間隔を `429 slow_down` で断る

**セッション**：

- 2 つ目の要素を通って作ったセッションは、今のセッションと同じ（アクセストークン 15 分、リフレッシュトークン 30 日、ローテーションと再提示の検知）。リフレッシュの応答が失われたときの扱いは [ADR 0007](0007-server-auth-derived-auth-key.md) の 2-1
- **リフレッシュでは、パスキーを求めない。** リフレッシュトークンは、2 つ目の要素を通ったセッションにだけ出ている。リフレッシュのたびに求めると、CLI と拡張が使えなくなる
- **最初のパスキーを登録したら、ほかのセッションを失効させる**（登録した端末のセッションは残す。拡張用のセッションも失効させる）。2 つ目の要素を求める前に作られたセッションは、攻撃者のものかもしれないため。WebUI は、登録の前に「ほかの端末はログインし直しになる」と出す
- セッションに `second_factor_at`（最後に 2 つ目の要素を確かめた時刻）を持つ。2 つ目の要素を通ったログインで作ったセッションは、その時刻を入れる。パスキーの追加・削除・復旧コードの作り直し（6）は、5 分以内に 2 つ目の要素を確かめたセッションに限る（step-up）。データを読めなくしうる操作も、パスキーのあるアカウントでは step-up を求める。盗んだアクセストークンだけで、でたらめのラップや鍵に置き換えたり消したりさせないため。
  - 対象：Vault の完全な削除（`DELETE /vaults/{id}`）、アイテムの完全な削除（`DELETE /vaults/{id}/items/{item_id}?purge=true`）、Vault の鍵のローテーションの開始と確定（`POST /vaults/{id}/rotation`、`POST /vaults/{id}/rotation/commit`）、全 Vault のラップを置き換える第 2 段の切り替え（`POST /account/master-kdf`）と鍵の階層の切り替え（`POST /account/key-hierarchy`）（#193、#199）
  - 求めないもの：ゴミ箱へ移す削除（戻せる）と、ローテーションの取りやめ（`DELETE /vaults/{id}/rotation`。確定できないローテーションを残さない）
  - ローテーションは、確定のときに加えて始めるときにも求める。CLI のように step-up できないクライアントが、確定できないローテーションを残さないため。始めてから 5 分を過ぎて確定するときは、WebUI がもう一度パスキーで確かめる。CLI は確かめ直せないので、確定を断られたらローテーションを取りやめる。取りやめは、そのローテーションの ID を付けて送り（`DELETE /vaults/{id}/rotation?rotation_id=`）、ほかの端末が始め直したものは消さない
  - ログインやロック解除のときの第 2 段の自動の切り替えは、step-up の時間を過ぎていれば断られ、次の機会にやり直す（利用者には知らせない）
  - CLI と拡張は step-up できないので、断られたら WebUI へ案内する
  - パスキーが使えない利用者（キャンセルした・この端末に無い・合わない、サーバかブラウザの WebAuthn の設定の誤り）には、WebUI がエラーに［復旧コードでログイン］を添える。押すとログアウトし、2 つ目の要素を復旧コードの入力から始めるログインの画面を出す。そのアカウントをこの端末に保存していればマスターパスワードだけを、ほかのアカウントを保存していれば、メールアドレスを入れたうえで 3 つとも入力させる。復旧コードでのログインは 2 つ目の要素を確かめたことになるので、ログインし直してから 5 分以内なら、これらの操作とパスキーの削除ができる（アカウントの削除、ADR 0016 の 5 と同じ）
- 拡張用のセッション（ADR 0014 の 2）は、今どおり普通のセッションから発行する。パスキーの API は `api::scope` の一覧に入れないので、拡張用のセッションからは呼べない

### 5. 復旧コード

- **作り方**：最初のパスキーを登録したとき、サーバが 10 個の復旧コードを作り、登録の応答で一度だけ返す（`SecretJsonResponse`）。1 個は 80 ビットの乱数を Crockford の base32 で 16 文字にし、`XXXX-XXXX-XXXX-XXXX` の形で出す。WebUI は、控えたことを確かめるまで画面を閉じさせない
- **保存の形**：サーバは、ハイフンを除いて大文字にそろえた値に、アカウントの ID を前に付けて SHA-256 を取ったものだけを保存する（`recovery_codes` テーブル）。80 ビットあるので、Argon2id のような重いハッシュは要らない（サーバの DB が漏れても、ハッシュから元の値を探すのは現実的でない）
- **使い方**：保留中のログインで `POST /auth/login/recovery`（`pending_login_id`、`poll_secret`、`recovery_code`）。CLI は端末の入力で聞き（コマンドの引数では受け取らない）、拡張はポップアップで聞く。WebUI はパスキーの画面に［復旧コードを使う］を出す
- **使ったら消す**：合ったコードの行を、トークンを出すのと同じトランザクションで消す。復旧コードで作ったセッションは `second_factor_at` を入れるので、続けて新しいパスキーを登録できる。WebUI は、復旧コードでログインしたら、パスキーの一覧と残りの個数を出し、無くしたパスキーの削除と登録し直しを促す
- **作り直し**：step-up したセッションで `POST /account/recovery-codes` を呼ぶと、古いコードをすべて消して 10 個作り直す
- **パスキーを全部消したら**、復旧コードも消す（2 つ目の要素を求めないアカウントに戻る）

### 6. サーバに置くものと API

migration（`0008_passkeys.sql`）で次のテーブルを足す。

| テーブル | 持つもの |
|---|---|
| `webauthn_credentials` | `user_id`、クレデンシャル ID（`credential_id`、一意）、クレートが返すパスキーの記録（公開鍵、署名の回数、バックアップのフラグ。JSON）、利用者が付けた名前（`name`）、`created_at`、`last_used_at` |
| `recovery_codes` | `user_id`、`code_hash`（5 の SHA-256）、`created_at`。主キーは (`user_id`, `code_hash`) |
| `pending_logins` | `id`、`user_id`、`poll_secret_hash`、`user_code_hash`、`device_name`、その場の確かめと承認の画面の challenge の状態（JSON）、`approval_token_hash`、`status`（`pending` / `approved`）、試行の数（`attempts`）と確かめている途中の数（`in_flight`）、`created_at`、`expires_at`、`last_poll_at`、`approved_at` |
| `webauthn_challenges` | 登録と step-up の challenge の状態（`id`、`user_id`、`session_id`、`purpose`、状態の JSON、`expires_at`）。1 回使ったら消す。セッションと用途ごとに 1 つだけ持つ |
| `second_factor_failures` | アカウントごとの 2 つ目の要素の失敗の回数とロックの期限（4。複数のプロセスで数えをそろえるため DB に置く） |
| `rate_limits` | 照会の失敗の回数（4。サーバ全体の枠と、送り元ごとの枠）。窓の終わった行は定期処理で消す |

- challenge の状態を DB に置くのは、複数のプロセスでサーバを動かしても、どのプロセスでも検証できるようにするため（今の検証子の層も、別のプロセスを考えた作りになっている）。切れた行は、今の定期処理で消す
- `sessions` に `second_factor_at INTEGER` を足す。`users` に WebAuthn の利用者のハンドル（`webauthn_user_handle`）を足す
- パスキーを登録したアカウントに、`second_factor_at` の無い普通のセッション（`sessions.kind = 'full'`）を作らせないトリガー（`sessions_require_second_factor`）を置く。更新の途中に、パスキーを知らない古い版のサーバが同じ DB に残っていても、2 つ目の要素を飛ばしたログインを DB で断る。リフレッシュは行を更新するだけなので当たらない
- **署名の回数**：クレートの検証に任せ、記録した値より小さい回数が来たら断る。同期するパスキー（スマホ、パスワードマネージャー）は常に 0 を返すので、0 のままなら比べない（WebAuthn の仕様どおり）
- **attestation** は求めない（`none`）。利用者の確認（user verification）は `required` にする（Windows Hello、スマホ、PIN を設定したセキュリティキー）
- パスキーの名前（`name`）は平文で持つ（`sessions.device_name` と同じ扱い）。WebUI は、名前に秘密を書かないよう、既定の名前（「Windows Hello」「iPhone」など、ブラウザの情報から作る）を入れる

API（`/api/v1` の下）：

| メソッドと route | 認証 | すること |
|---|---|---|
| `POST /auth/login` | なし | 2 の 202 を足す |
| `POST /auth/login/passkey/options`、`POST /auth/login/passkey` | `poll_secret` | WebUI のその場の確かめ（3-1） |
| `POST /auth/login/approvals/lookup`、`.../approve`、`.../deny` | 照会は `user_code`、承認と拒否は `approval_token`（承認はパスキーも） | 承認の画面（3-2） |
| `POST /auth/login/approvals/options` | `approval_token` | 承認の画面で確かめに失敗したあと、同じ `approval_token` でパスキーの要求のオプションを取り直す（3-2）。照会の回数の制限では数えない |
| `POST /auth/login/poll` | `poll_secret` | CLI と拡張のポーリング（3-2） |
| `POST /auth/login/recovery` | `poll_secret` と復旧コード | 5 |
| `GET /account/passkeys` | 普通のセッション | 一覧（名前、作った日、最後に使った日） |
| `POST /account/passkeys/registration/options`、`POST /account/passkeys` | 普通のセッション＋下の条件 | 登録。最初の 1 つなら、本文に `auth_key` を入れて Auth Key を照らし直す（`SecretJson`）。2 つ目からは step-up を求める。最初の 1 つなら、応答で復旧コードを返し、ほかのセッションを失効させる |
| `PATCH /account/passkeys/{id}` | 普通のセッション | 名前を変える |
| `DELETE /account/passkeys/{id}` | step-up | 削除。最後の 1 つなら復旧コードも消す |
| `POST /account/step-up/options`、`POST /account/step-up` | 普通のセッション | パスキーで確かめ、`second_factor_at` を入れる |
| `POST /account/recovery-codes`、`GET /account/recovery-codes` | step-up / 普通のセッション | 作り直し / 残りの個数 |

- **最初の登録で Auth Key を照らし直す理由**：盗んだアクセストークンだけで攻撃者が自分のパスキーを登録すると、本来の利用者がログインできなくなる（復旧コードも攻撃者に渡る）。最初の登録は、マスターパスワードと Secret Key を知っていることを確かめてから通す。照らし直しの失敗は、Auth Key の `LoginLimiter` で数える
- 古いクライアントは 202 の本文をトークンとして読めずに失敗する。パスキーを登録したアカウントだけに起きるので、WebUI・CLI・拡張の対応がそろうまで版を出さない（9）

### 7. 守るものと、守らないもの

守るもの：

- マスターパスワードと Secret Key が漏れても、パスキー（か復旧コード）が無ければセッションを始められない
- 盗んだアクセストークンだけでは、パスキーの登録・削除・復旧コードの作り直しができない（6、4 の step-up）。パスキーのあるアカウントでは、Vault やアイテムの完全な削除、鍵のローテーション、第 2 段と鍵の階層の切り替えもできない（4）
- パスキーを足す前に作られていた、攻撃者のものかもしれないセッションを、最初の登録で切る（4）

守らないもの：

- **承認の画面のフィッシング**（3-2）：Auth Key を手に入れた攻撃者が、利用者をだまして自分のログインを承認させる。画面の端末の名前とコードの照合で減らすが、なくせない
- **すでに始まったセッション**：盗まれたリフレッシュトークンは、パスキーが無くても使える。セッションの一覧から失効させる（ADR 0007 の 2）
- **端末のマルウェア**：ログインした端末でメモリやトークンを読まれることは、2 つ目の要素では防げない（ADR 0004・0014 の範囲）
- **サーバの侵害**：サーバを乗っ取られれば、2 つ目の要素の確かめは飛ばされる。データはゼロ知識の境界で守る（ADR 0003）。これは 2FA を足す前と変わらない

### 8. 使うクレート

2026-12-10 に crates.io で見た状態。

| クレート | 版と更新 | ライセンス | 中身 | 評価 |
|---|---|---|---|---|
| **`webauthn-rs`**（kanidm） | 0.6.3（2026-12-10）。0.5 系も 2026-04 まで直している | MPL-2.0 | RP（サーバ）側の登録と検証。`Passkey` の記録を serde で保存できる。0.6 で暗号を OpenSSL から RustCrypto（`crypto-glue` を通す）に移した | 採る |
| `webauthn_rp` | 0.3.0（2025-04） | MIT OR Apache-2.0 | RP 側。RustCrypto を直接使う | 利用者と保守の人が少ない |
| `passkey`（1Password の passkey-rs） | 0.6.0（2026-10） | MIT OR Apache-2.0 | 認証器とクライアントの側の実装が中心 | RP の検証には向かない |
| 自前（`coset` と `p256` などで検証を書く） | — | — | CBOR・COSE・authenticator data の解釈から書く | 実装の誤りを埋めやすい。ADR 0007 の「実装バグを埋め込みにくく」に反する |

**`webauthn-rs` 0.6 を採る。** RP の側で最も使われていて、passkey の API（user verification を必須にし、attestation を求めない）がこの ADR の要件に合う。

- MPL-2.0 は、配布物に入れてよいライセンスの一覧（`third-party/about.toml`）に入っている。ファイル単位のコピーレフトなので、クレートのファイルを書き換えて配るときだけ公開の義務が出る
- `crypto-glue` が、serk が使っているものより新しい版の RustCrypto（`sha2`、`hkdf` など）を引き込み、同じクレートの 2 つの版がビルドに入る見込み。サーバだけの依存なので、WASM と CLI の大きさには響かない。実装の PR で `cargo tree -d` を見て、差を書く
- 0.6 は出たばかりなので、実装の時点で 0.6 系の最新を使い、`cargo audit`（RustSec）を通す

### 9. 実装の段取り

PR は次の 4 本に分ける。上から順にマージする。版は 4 本がそろってから出す。

1. **サーバ**：設定（`SERK_PUBLIC_URL`、`SERK_WEBAUTHN_RP_ID`）、migration、`webauthn-rs`、登録・削除・step-up・復旧コードの API、`/auth/login` の 202 と保留中のログイン、`passkey`・`approvals`・`poll`・`recovery` の API、4 の制限、最初の登録でのセッションの失効。結合テストは、`webauthn-rs` のテスト用の認証器（ソフトウェアの認証器）で登録と検証を通す。大きければ、登録まで（1a）とログインでの強制（1b）に分ける。1b を先にマージしても、パスキーを登録できるのは 2 の WebUI からなので、登録したアカウントは無い
2. **WebUI**：アカウントの設定にパスキーの一覧・登録・削除・名前の変更、復旧コードの表示と作り直し、ログインの 202 からのその場の確かめ、復旧コードでのログイン、承認の画面（`/login/approve`）。e2e は、Chrome の DevTools Protocol の仮想の認証器（`WebAuthn.addVirtualAuthenticator`）で確かめる
3. **CLI**：`serk login` の 202 の扱い（コードと URL を出す、ブラウザを開く、ポーリング）、`--recovery-code`（値は端末の入力で聞く）、古いサーバ（202 を返さない）とも動くこと
4. **Chrome 拡張**：ログインの 202 の扱い（承認の画面のタブを開く、service worker からのポーリング、`chrome.storage.session` での保留の保持）、復旧コードの入力

## 却下した案

- **パスキーの PRF 拡張で鍵を包み、マスターパスワードの代わりに解錠に使う**：パスキーが鍵の階層に入り、ADR 0003 のゼロ知識の境界と二要素の鍵導出を変える。対応する認証器とブラウザがそろっておらず、パスキーを無くしたときの鍵の復旧も設計し直しになる。#154 は認証だけを足すので、範囲の外とした（「今後」）
- **TOTP を先に入れる**：共有の秘密をサーバに置くことになり、サーバの DB が漏れると 2 つ目の要素も漏れる。フィッシングにも弱い。#154 の合格ラインはパスキーを求めている
- **パスキーだけでのログイン（Auth Key を省く）**：鍵はマスターパスワードと Secret Key から導くので、ログインのあとの解錠でどのみち聞く。認証だけ省いても手間は減らない
- **リフレッシュのたびにパスキーを求める**：CLI と拡張が、アクセストークンの期限（15 分）ごとにブラウザでの承認を求めることになり、使えない
- **復旧コードを Argon2id で保存する**：80 ビットの乱数なので、重いハッシュを使ってもオフラインの総当たりへの守りは変わらない。ログインのたびに 10 個の照合が重くなるだけ
- **復旧コードで 2FA ごと外す（1 個のコード）**：1 個のコードで全部のパスキーを外す形は、コードが漏れたときの影響が大きく、使ったあとに 2FA を付け直す手間もかかる。使い捨ての 10 個にした

## 今後

- サーバ全体で 2 つ目の要素を必須にする設定（管理者が、パスキーの無いアカウントのログインを断る）
- セッションの最長の期間（リフレッシュで延ばし続けられる今の形に、上限を置く）
- Auth Key は合ったのに 2 つ目の要素を通らなかったログインを、WebUI に知らせる（マスターパスワードと Secret Key が漏れている疑い）
- PRF 拡張による解錠（却下した案の 1 つ目を、別の ADR で）
- CI 向けのスコープ付きのマシントークン（ADR 0007 の 3）。パスキーを登録したアカウントは、端末の対話なしにはログインできなくなるため
- 拡張がその場で WebAuthn を呼ぶ形（3-2 の C）。Chrome の扱いを確かめてから

## 参考

- [W3C: Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/)
- [RFC 8628: OAuth 2.0 Device Authorization Grant](https://www.rfc-editor.org/rfc/rfc8628)
- [kanidm/webauthn-rs](https://github.com/kanidm/webauthn-rs)
- [Chrome for Developers: Emulate authenticators（WebAuthn の仮想の認証器）](https://developer.chrome.com/docs/devtools/webauthn)
