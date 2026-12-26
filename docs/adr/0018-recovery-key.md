# 0018. マスターパスワードを忘れたときの復旧キー（Account Key に復旧キーのラップを足す）

- 状態: 決定
- 日付: 2026-12-10
- 関連: [ADR 0003](0003-zero-knowledge-crypto-and-key-derivation.md)、[ADR 0012](0012-kdf-cost-upgrade-on-login.md)、[ADR 0015](0015-passkey-second-factor.md)、[ADR 0016](0016-account-lifecycle.md)、[ADR 0017](0017-passkey-prf-unlock-and-account-key.md)、#163、#165

## 背景

serk はゼロ知識の設計で、マスターパスワードを忘れるとデータを読めない（ADR 0016 の 4）。ADR 0016 は、#155 では復旧の手段を持たない道（A）と緊急キット（B）を入れ、前もって作る復旧キーは「E. Account Key を足す」形で別の ADR に決めるとした。ADR 0017 は、PRF の解錠と復旧キーの共通の土台として Account Key を足した（ADR 0017 の 1）。

#163 の合格ラインは次のとおり。

- 前もって復旧キーを作っておいた利用者は、マスターパスワードを忘れても、復旧キーと Secret Key で新しいマスターパスワードを設定し、すべてのアイテムを読める
- 復旧キーを作る・作り直す・無効にすることが、WebUI でできる
- サーバは、復旧キーが無いとデータを読めない（ゼロ知識の境界を崩さない）
- 復旧キーを使ったことが、利用者に分かる

### ほかの製品（2026-12-10 に確かめた状態）

| 製品 | 復旧の手段 | 何を包むか | ほかに要るもの | 使ったあと | 確かさ |
|---|---|---|---|---|---|
| 1Password（個人・ファミリー） | Recovery code | key set の対称鍵。32 バイトの乱数から HKDF で、包む鍵と SRP の検証子を分けて作る | メールの確認コード。Secret Key は要らない | 使ったあとも有効。復旧で Secret Key を作り直し、全端末でサインインし直す。作ってから 1 時間は使えない、最近サインインしていたら中止する、などの制限をサーバが置く | ホワイトペーパーとヘルプで確かめた。コードの表記と、完了の知らせは確かめられなかった |
| Bitwarden | 2 段階認証の Recovery code | 何も包まない（2 段階認証を外すだけ） | メールアドレスとマスターパスワード | 2 段階認証を全部外し、コードを作り直す。メールで知らせる | ヘルプとサーバのソースで確かめた |
| Bitwarden | Emergency Access・組織の Account Recovery | アカウントの対称鍵を、相手か組織の公開鍵で包む | 指名した人か管理者 | 新しいマスターパスワードを設定する | ヘルプで確かめた |
| Proton | Recovery phrase（BIP39 の 12 語、128 ビット） | ユーザーの秘密鍵を、フレーズから作った鍵で暗号化し直したもの。SRP の検証子も置く | なし | ヘルプは「one-time」と書くが、使ったあと無効になるかは確かめられなかった | ヘルプとソースで確かめた |
| Dashlane | Account Recovery Key（28 文字） | マスターパスワードそのもの | メールのコードか 2 段階認証 | 1 回だけ。マスターパスワードを変えても無効になる | セキュリティの文書で確かめた |

serk の作り（Account Key を復旧キーで包み、所持を示す値を別に作る）は、1Password と Proton の形に近い。Dashlane のようにマスターパスワードを包む形は、パスワードを変えるたびに作り直しが要る（ADR 0016 の 4 の C と同じ問題）。1Password は Secret Key を要らなくし、代わりにメールの確認と時間の制限を置く。serk はメールを送らない（ADR 0016 の 3-1）ので、Secret Key を混ぜる（2）。

### この ADR が置く前提

- 鍵の階層は ADR 0017 の版 2（Master Key → Account Key → Vault Key）。復旧キーは、版 2 のアカウントでだけ作れる
- 復旧キーが助けるのは「マスターパスワードを忘れた」場合だけ。Secret Key も無くした場合は助けない（Secret Key の控えは緊急キット（#165）の役目）。#163 の合格ラインも「復旧キーと Secret Key で」としている

## 決定

### 1. 復旧キーの形

- 128 ビットの乱数をクライアントが作る。サーバには送らない
- 表記は Secret Key と同じ規則（ADR 0003 の 2-1。RFC 4648 の base32 で 26 文字、5 文字ずつ `-` で区切る）にし、先頭に種類を示す `RK-` を付ける（`RK-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X`）。`R` と `K` は base32 の文字なので、読むときは「空白と `-` を除いた 28 文字の先頭が `RK`」のときだけ先頭の 2 文字を外し、残りを Secret Key と同じ規則で読む。復旧キーの欄では `RK` を必須にし、無ければ「Secret Key ではなく、復旧キーを入れてください」と出す。Secret Key の入力欄に `RK` で始まる 28 文字を入れたら「これは復旧キーです」と出す。復旧の画面で 2 つの欄が同じ値なら、送らずに知らせる。外す規則は `serk-core` の `secret_key` モジュールの読み書きと共通の関数にし、golden vector に入れる
- 強さ：復旧キーのラップは、復旧キー（128 ビット）と Secret Key（128 ビット）の両方から作った鍵で包む（2）。サーバの DB が漏れても、総当たりは現実的でない。Argon2id のような重い導出は要らない（ADR 0015 の 5 の復旧コードと同じ考え方）
- 1 つのアカウントに有効な復旧キーは 1 つだけ。作り直すと前のものは使えなくなる

### 2. 鍵の導出

```text
prk_r              = HKDF-Extract(salt = Secret Key, IKM = 復旧キー)
Recovery Wrap Key  = HKDF-Expand(prk_r, "serk/v1/recovery-wrap-key")   … Account Key を包む
Recovery Auth Key  = HKDF-Expand(prk_r, "serk/v1/recovery-auth-key")   … 復旧を始めるときにサーバへ示す
```

- **Secret Key を混ぜる**：復旧キーだけが漏れても（印刷した紙を見られた、など）、Secret Key が無ければ開けない。ADR 0003 の二要素の鍵導出と、ADR 0017 の 3（PRF Wrap Key に Secret Key を混ぜる）にそろえる
- **Recovery Auth Key**：Auth Key（ADR 0007）と同じく、包む鍵とは別のラベルで作る。サーバは Recovery Auth Key から Recovery Wrap Key を作れない
- ラップの AAD は `record_kind = account_key_recovery`、`vault_id` は空、`item_id` に復旧キーの ID（`recovery_key_id`、作るたびにクライアントが作る 16 バイトの乱数）を入れる（ADR 0017 の 1 の `account_key_prf` と同じ形）
- **ラップの v2**（2026-12-22 追記、#330）：上の AAD（v1）には Account Key の ID が入っていないので、`vault_id` に Account Key の ID を入れ、`record_kind` を `account_key_recovery_v2` にした v2 を足す。作るのも読むのも v2 だけ（2026-12-24 改訂）。サーバの申告を使わないことと、戻せない更新であることは、ADR 0017 の 1 のとおり
  - **v1 の復旧キーでは復旧できない**（2026-12-24 改訂）：復旧の画面は、新しいマスターパスワードを決める前に止まり、マスターパスワードでのログインと復旧キーの作り直しを案内する。サーバのデータは変えない。マスターパスワードも忘れていると開けないので、使っているアカウントに v1 の復旧キーが無いことを確かめてから、v1 を読む処理を消した。ほかのサーバをこの版に上げるときは、先に、利用者がマスターパスワードでログインできることを確かめる（[serk-server をコンテナで動かす](../server-container.md)の「版を上げる」）
  - v1 を読んでいたあいだは、ID を確かめていない Account Key を、復旧の完了のときだけ新しい Master Key で包んでいた（鍵束の `wrap_recovered_account_key_for`）。サーバが「今の ID ＋ 古いラップ」を返すと、古い Account Key が今の ID で固定されるので、v1 を読む処理と一緒に消した

### 3. サーバに置くもの

`users` に列を足す（新しい migration）。

| カラム | 中身 |
|---|---|
| `users.recovery_wrapped_account_key` | Recovery Wrap Key で Account Key を包んだエンベロープ。NULL なら復旧キーは無い |
| `users.recovery_key_id` | 復旧キーの ID |
| `users.recovery_account_key_id` | 包んだ Account Key の ID（ADR 0017 の `account_key_id`） |
| `users.recovery_verifier` | `SHA-256("serk/v1/recovery-verifier" ‖ users.public_id ‖ Recovery Auth Key)` |
| `users.recovery_created_at` | 作った時刻 |
| `users.recovery_wrap_format` | ラップの形式の番号（v2 なら 2）。NULL は、番号を送らないクライアントが作った v1（2026-12-22 追記。migration `0023_account_key_wrap_format.sql`） |
| `users.recovery_used_at`、`users.recovery_used_device` | 最後に使った時刻と端末の名前（5） |
| `users.recovery_pending_*`（ラップ、ID、Account Key の ID、検証子、期限、形式の番号） | 作り直しの保留（4）。`confirm` で上の列に移す |
| `recovery_attempts` テーブル | 復旧の試み（5） |
| `sessions.revoked_reason`、`sessions.revoked_at` | 失効の理由（`recovery` / `password_changed` など）と時刻（6） |

- **形式の番号**（2026-12-22 追記、#330）：復旧キーの平文が無いとラップを開けないので、設定の画面で v1 か v2 かを確かめられない。そこで、作ったクライアントが番号を申告する。`PUT` の本文に `wrap_format`（受け付ける値は 2 だけ。ほかの値と省略は 400 `invalid_wrap_format`。省略は 2026-12-24 から断る）を足し、`GET` が `recovery_wrap_format` を返す。`confirm` は保留の番号を今の列に写す。前の版が置いた番号の無い保留は、`confirm` でも 400 で断り、今の復旧キーを残す。番号の無い既存の復旧キーは、そのまま読む。ラップを消すときは番号も消す。番号は作り直しの案内にだけ使い、鍵を開く判断には使わない（ADR 0017 の 6）
  - 採らなかった案：作った端末のブラウザに控える（ほかの端末では分からず、作り直した人にも案内が出続ける）。作った日時を配布の日と比べる（サーバごとに更新の日が違い、古い WebUI を開いたままのタブが v1 を作ることもある）。復旧キーの ID の形で見分ける（ID は乱数と決めてある）
- 検証子は SHA-256 1 回でよい。Recovery Auth Key は 256 ビットの値で、総当たりできない（復旧コードの保存と同じ考え方。ADR 0015 の 5）
- サーバが受け取るのは、ラップ（暗号文）と Recovery Auth Key だけで、復旧キー・Secret Key・Recovery Wrap Key・Account Key は受け取らない

### 4. 作る・作り直す・無効にする

| メソッドと route | 認証 | すること |
|---|---|---|
| `GET /account/recovery-key` | 普通のセッション | 復旧キーの ID（`recovery_key_id`。無ければ null）、作った日、最後に使った日 |
| `PUT /account/recovery-key` | 普通のセッション＋本人の確かめ | 作る・作り直す（保留）。本文（`SecretJson`）は `{ "current_auth_key", "expected_recovery_key_id", "recovery_key_id", "recovery_wrapped_account_key", "wrap_format", "account_key_id", "recovery_auth_key" }`。保留の列（`recovery_pending_*`）に置くだけで、今の復旧キーは使えるまま |
| `POST /account/recovery-key/confirm` | 普通のセッション | 本文 `{ "recovery_key_id" }`。保留のものを今の復旧キーに切り替える |
| `DELETE /account/recovery-key` | 普通のセッション＋本人の確かめ | 無効にする。列を NULL にする |

- **本人の確かめ**：ADR 0016 の 2-5 と同じ（`current_auth_key` の照らし直し、パスキーがあれば step-up、`auth_epoch` の照合）。PRF でログインしたセッション（ADR 0017 の 4）でも Auth Key を求める。復旧キーは、パスワードを飛ばしてアカウントを取り戻す手段なので、パスワードを知る人にだけ作り替えさせる
- **Account Key の ID を照らす**：書き込みのトランザクションで、本文の `account_key_id` が今の `users.account_key_id` と同じかを確かめる（ADR 0017 の 2-1 と同じ。違えば 409 `account_key_changed`）
- **作る手順（WebUI）**：Account Key を開いた状態で、復旧キーを作り、2 の導出でラップと Recovery Auth Key を作る。送る前に、作ったラップを開けることを確かめる。`PUT` は保留として置くだけなので、控える前に画面を閉じたりタブが落ちたりしても、前に控えた復旧キーは使えるまま残る。WebUI は復旧キーを一度だけ出し（ADR 0015 の 5 の復旧コードと同じく、控えたことを確かめるまで画面を閉じさせない。控えの方法は 7）、利用者が控えたと確かめたら `confirm` を送る。`confirm` は、保留の `recovery_key_id` が本文と同じで、`account_key_id` が今の値と同じときだけ、1 つのトランザクションで保留を今の列に移す。保留は 30 分で切れ、定期処理で消す
- **並んだ作り直し**：`PUT` の `expected_recovery_key_id`（今の復旧キーの ID。無ければ null）が今の値と違えば 409 `recovery_key_changed` で断る。保留は 1 つだけ持ち、新しい `PUT` は前の保留を置き換える。`confirm` は保留の ID と照らすので、2 つのタブで同時に作り直しても、控えたほうのキーだけが有効になる
- 置き換えと削除のあとは、WAL の切り詰め待ちを記録し、コミットのあとにチェックポイントを行う（ADR 0012 の 8。古いラップを WAL に残さない）
- CLI は作らない・作り直さない（WebUI に案内する）。控える画面と印刷を WebUI に 1 つにするため
- **Account Key の作り直し**（ADR 0017 の 1-1）では、復旧キーのラップを消す。WebUI は作り直しのあとに「復旧キーが無効になりました。作り直してください」と出す

### 5. 忘れたときの流れ（復旧）

```text
クライアント（WebUI）                               サーバ
  │ email、Recovery Auth Key
  │ POST /auth/recovery/start ─────────────────────▶ 検証子と照らす
  │                                                  合わない・アカウントが無い → 401（同じ応答）
  │                                                  パスキーが無い → 200 recovery_id, recovery_secret,
  │                                                    recovery_wrapped_account_key, kdf の情報
  │                                                  パスキーがある → 202 second_factor_required
  │（202 なら、POST /auth/recovery/second-factor でパスキーか復旧コードを通し、200 の中身を受け取る）
  │ Account Key を開き、新しいパスワードで Master Key を作り、Account Key を包み直す
  │ POST /auth/recovery/complete ──────────────────▶ 1 つのトランザクションで入れ替え
  │◀─────────────────────────────────────────────── 新しいセッションのトークン
  │ 新しい復旧キーを作る画面に進む（4）
```

- **始める**：`POST /auth/recovery/start`（認証なし。本文は `{ "email", "recovery_auth_key", "device_name" }`、`SecretJson`）。メールアドレスの無いアカウント、復旧キーの無いアカウント、合わない値には、同じ 401 を返す。照合は SHA-256 1 回なので、アカウントの有無で処理時間はほとんど変わらないが、無いアカウントでもダミーの値で同じ計算をする。失敗は、メールアドレスごと（ログインの `LoginLimiter` と同じ枠）と送信元ごと（ADR 0016 の 1-2 と同じ仕組み）で数えて絞る。サーバ全体の枠は置かない（Recovery Auth Key は 256 ビットで推測への守りを足さず、誤った値を送り続けるだけで全員の復旧を止められるため。ADR 0016 の 1-2 の招待のコードと同じ理由）。ADR 0015 の 4 のアカウントの 2 つ目の要素のロックのあいだは 429 を返す
- **試みの置き場所**：通ったら、`recovery_attempts` テーブル（`id`、`user_id`（`users` への `ON DELETE CASCADE`。ADR 0016 の 5-1 の結合テストの対象に入れる）、`secret_hash`、`recovery_key_id`・`account_key_id`・`auth_epoch`（始めたときの値）、`second_factor_required`、`second_factor_passed_at`、`used_recovery_code_hash`、`device_name`、`created_at`、`expires_at`（10 分））に行を作り、`recovery_id` と `recovery_secret` を返す。1 つのアカウントに未完の試みは 1 つだけで、新しい `start` は前の試みを消す。最初のパスキーの登録とパスキーの全削除（ADR 0015 の 4・5）は、同じトランザクションで未完の試みを消す
- **2 つ目の要素**：パスキーを登録したアカウントでは、ログインと同じく 2 つ目の要素（パスキーか、ADR 0015 の 5 の復旧コード）を求める。復旧キーと Secret Key だけで 2 段階認証を飛ばせると、緊急キットと復旧キットを手に入れた人が、パスキーを持たずにアカウントを取れる。パスキーも復旧コードも無くした利用者は、復旧キーでも取り戻せない（ADR 0016 の 4-2 の消して作り直す道になる）
  - ADR 0015 の保留中のログイン（`pending_logins`）は使わない。そこで 2 つ目の要素を終える API（`/auth/login/passkey`、`/auth/login/recovery`、`/auth/login/poll`）はトークンを出すので、乗せると、パスワードを変えずに復旧キーを残したままセッションが取れてしまう
  - 専用の `POST /auth/recovery/second-factor/options` と `POST /auth/recovery/second-factor`（`recovery_id`、`recovery_secret` と、アサーションか復旧コード）を置く。WebUI のその場の確かめ（ADR 0015 の 3-1）と同じ呼び方だけを受け付け、承認の画面（ADR 0015 の 3-2）は使わない。承認の画面に回すと、攻撃者が始めた復旧を利用者に承認させられ、パスワードの再設定まで進むため
  - パスキーで通ったら `second_factor_passed_at` を入れる。復旧コードで通ったら、そのコードはまだ消さず、ハッシュを `used_recovery_code_hash` に控える（`complete` のトランザクションで消す。`complete` が 409 で失敗したときにコードだけ失われないように）。通ったら、下の「応答」の中身を返す。失敗は ADR 0015 の 4 の 2 つ目の要素の失敗として数える
- **応答**：パスキーが無いアカウントでは `start` の 200 で、パスキーのあるアカウントでは `second-factor` の 200 で、`recovery_wrapped_account_key`、復旧キーの ID（`recovery_key_id`。復号時の AAD の `item_id`）、`account_key_id`、第 1 段の情報（`kdf-params` と同じ）、今の第 2 段の目標、`master_key_generation` を返す。トークンは出さない。第 2 段の目標が変わって `complete` が 409 `kdf_target_changed` になったときは、`POST /auth/recovery/params`（`recovery_id`、`recovery_secret`）で目標と世代を取り直す
- **新しいパスワード**：クライアントは Account Key を開き、新しいマスターパスワードで第 1 段・第 2 段を導出する（`kdf_salt` と `base_cost` は変えない。第 2 段は ADR 0016 の 2-2 の表のとおり）。新しい Master Key で Account Key を包み直し、送る前に開けることを確かめる
- **復旧キーは使い捨て**：`complete` で、今の復旧キーの列（と保留の列）を NULL にする。使った復旧キーを残すと、印刷した紙を見た人が、次の忘れたときまで使い続けられるため。新しい復旧キーは、`complete` の中では作らず、完了のあとの画面で 4 の手順（`PUT` と `confirm`）で作らせる。クライアントは新しいパスワードの Auth Key をまだメモリに持っているので、`current_auth_key` に使える。控える前に画面を閉じても、復旧キーが無い状態がはっきりするだけで、誰も知らないキーがサーバに残ることは無い。設定の画面は「復旧キーがありません」と出して作るよう促す
- **完了**：`POST /auth/recovery/complete`（本文は `{ "recovery_id", "recovery_secret", "new_auth_key", "master_kdf", "expected_generation", "wrapped_account_key", "account_key_id" }`）。認証なしで呼べるので、サーバはまず軽い照合（`recovery_secret` のハッシュ、期限、2 つ目の要素を通したか）を行い、通ってから新しい検証子の Argon2id を、書き込みのロックの前に計算する（ADR 0016 の 2-4）。計算は、ADR 0016 の 1-2 の登録と同じく、ログインのための枠を空けておく同時実行の上限に入れる。そのあと 1 つのトランザクションで次を行う
  1. 試みが有効（期限内、未使用）で、`recovery_key_id`・`account_key_id`・`auth_epoch` が始めたときのままかを確かめる。本文の `account_key_id` が `users.account_key_id` と `users.recovery_account_key_id` の両方と同じで、`key_hierarchy` が 2 かを確かめる（違えば 409 `account_key_changed`）。この時点のパスキーの数を数え、1 以上なのに 2 つ目の要素を通していなければ断る（ADR 0016 の 2-5 の最後の項と同じく、要るかどうかを確定のトランザクションの中で決める）
  2. ADR 0016 の 2-4 の 1〜7 のうち、本人の確かめと Vault のラップに関わるもの以外を行う（検証子の層の照合、`auth_epoch` を 1 増やす、`users.wrapped_account_key` を置き換える、第 2 段のパラメータを書いて世代を 1 増やす、すべてのセッションと保留中のログインを失効させる、WAL の切り詰め待ちを記録する）。版 2 では Vault のラップは変わらないので、ADR 0016 の 2-4 の 2 の Vault の集合の照合と 409 `rotation_pending` は行わない。パスワードを忘れた利用者は、保留中のローテーション（ADR 0013）を確定も取りやめもできないため。保留中のローテーションは、Vault Key を Account Key でラップしているので、Master Key の世代が変わっても続けられる（ADR 0017 の 1 の「版 2 では、Master Key を変える確定でローテーションの照合を外す」）
  3. 復旧キーの列と保留の列を NULL にし、`recovery_used_at` と `recovery_used_device` を書く。`used_recovery_code_hash` があれば、その復旧コード（ADR 0015 の 5）を消す。試みの行を消す。`LoginLimiter` のそのメールアドレスの記録をリセットする（ADR 0015 の 4 のリセットの時点に合わせる）
  4. 新しいセッションを作り、トークンを返す（`second_factor_at` は、2 つ目の要素を通したときに入れる）
- **途中で止まったとき**：完了のコミットの前なら、何も変わっていない（古いパスワードはまだ忘れたまま、復旧キーも使える）。コミットのあと応答を受け取れなかったら、新しいパスワードでログインし直し、設定の画面で復旧キーを作る
- **CLI**：`serk login` の 401 の案内（ADR 0016 の 4-1）に、WebUI の復旧の画面を足す。CLI からは復旧しない。復旧したあとは、CLI もログインし直しになる（すべてのセッションを失効させるため）

### 6. 使ったことを知らせる

serk はメールを送らない（ADR 0016 の 3-1）。サーバに記録し、クライアントが出す。攻撃者が復旧したときは、本来の利用者は新しいパスワードを知らず、ログインできない。そこで、ログインのあとの知らせに加えて、失効したセッションを持っていた端末にも知らせる。

- `GET /account`（ADR 0016 の 3-3）の応答に `recovery_used_at` と `recovery_used_device` を足す
- **ログインできる人への知らせ**：WebUI・CLI・拡張は、ログインしたあと、まだこの端末で知らせていない `recovery_used_at` があれば、「<日時> に <端末の名前> から、復旧キーでマスターパスワードが再設定されました」と出す。知らせた時刻はサーバと `account_id` ごとに端末に残す。拡張は［既読にする］を押すまで再表示し、押した通知の時刻を既読として記録する
- **失効したセッションを持っていた端末への知らせ**：復旧で失効させたセッション（`sessions.revoked_reason = recovery`、`revoked_at`）のアクセストークンやリフレッシュトークンを後から出した端末には、401 に `{"error": "session_revoked", "reason": "recovery", "at": <時刻>}` を返す。トークンを持っていた端末にだけ見えるので、アカウントの有無は漏れない。端末は、パスワードを聞く前に「<日時> に、復旧キーでこのアカウントのマスターパスワードが再設定されました。あなたがしたのでなければ、アカウントは乗っ取られています。サーバの管理者に連絡してください」と出す。乗っ取られたとき、利用者は自分でパスワードを変えられないので、案内は実際にできることにする。管理者は、ADR 0016 の 4-2 のサブコマンドでアカウントを消せる
- 失効理由を持つセッションの行は、元のリフレッシュトークンの期限にかかわらず、失効時刻（`sessions.revoked_at`）から 30 日間保持する。定期処理で 30 日を過ぎた行を削除する。
- 失効の理由は、パスワードの変更（ADR 0016 の 2-4）でも同じ形で `password_changed` を返す（ほかの端末が、なぜログインし直しになったかを知るため）
- 復旧ではすべてのセッションを失効させるので、ほかの端末は次の要求でログインし直しになり、そのときにこの知らせを見る
- セッションの一覧に、復旧で作ったセッションを `login_method = recovery_key` として出す（ADR 0017 の `sessions.login_method`）

### 7. 緊急キット（#165）との関係

- 復旧キーは、緊急キットとは別の 1 枚（「復旧キット」の PDF）にする。緊急キットには Secret Key が入るので、同じ紙に復旧キーを入れると、その 1 枚でマスターパスワードを知らなくても（パスキーが無ければ）アカウントを取り戻せてしまう
- 復旧キットには、サーバの URL、メールアドレス、復旧キー、作った日を入れる。Secret Key は入れない。「緊急キットとは別の場所に保管してください」と書く
- PDF は WebUI の中で作り、サーバに送らない（#165 と同じ）
- 緊急キットの「マスターパスワードを書く空欄」と復旧キーは、どちらもパスワードを忘れたときの道。空欄に書いた利用者には復旧キーは要らないが、書かない利用者のために復旧キーを用意する

### 8. ゼロ知識の境界

- サーバは、Recovery Auth Key の検証子と、Recovery Wrap Key で包んだ Account Key だけを持つ。サーバの DB とバックアップが漏れても、復旧キーと Secret Key の両方（合わせて 256 ビット）が無ければ Account Key は取り出せない
- サーバを乗っ取った人は、復旧の画面の JavaScript を書き換えて復旧キーを盗める。マスターパスワードを打たせて盗むのと同じで、ADR 0003 の WebUI の前提は変わらない
- 復旧キーを作り直す・無効にすると、古いラップは DB から消える。消す前のバックアップには古いラップが残り、古い復旧キーと Secret Key でその時点の Account Key を取り出せる。Account Key は作り直すまで変わらないので、古い復旧キーが漏れた疑いがあれば、作り直すだけでなく Account Key の作り直し（ADR 0017 の 1-1）を案内する

### 9. ADR 0016 との関係

- ADR 0016 の 4 の表の E を、この ADR で具体化する
- ADR 0016 の 4-1 の［マスターパスワードを忘れた場合］の画面に、「復旧キーを作ってあれば、復旧キーと Secret Key で新しいパスワードを設定できます」と［復旧キーを使う］を足す。復旧キーが無ければ、今どおり 4-2 の消して作り直す道を出す（画面は、アカウントに復旧キーがあるかを出さない。メールアドレスだけで有無が分かると、登録済みかが漏れるため）
- ADR 0016 の 2（パスワードの変更）の確定の手順を、復旧の完了（5）でも使う。`account.rs` の共通の関数に、本人の確かめの方法（`current_auth_key` か復旧か）を引数で渡す
- ADR 0016 の 4-2（データを消して作り直す道）は残す。復旧キーを作っていない利用者と、Secret Key も無くした利用者のため

### 10. 実装の段取り

ADR 0017 の段取り（9）の上に置く。復旧キーは版 2 のアカウントでだけ作れるので、版 2 を有効にしたあとに出す。

| 順 | PR | 触るもの | 前に要るもの |
|---|---|---|---|
| 1 | **ADR 0018**（この文書） | `docs/adr` | ADR 0017 |
| 2 | **serk-core・serk-wasm：復旧キー** | 表記（`RK-`）、2 の導出、AAD の `account_key_recovery`、golden vector | ADR 0017 の段取りの 2 |
| 3 | **サーバ：復旧キー** | migration、4 と 5 の API、`GET /account` の知らせ、制限 | ADR 0017 の段取りの 3・3a、ADR 0016 のサーバの PR（パスワードの変更の共通の関数）、#154 のサーバの PR（保留中のログイン） |
| 4 | **WebUI：復旧キー** | 設定の画面（作る・作り直す・無効にする）、復旧キット、忘れたときの画面からの復旧、知らせ | 3、ADR 0017 の段取りの 5、#165 |
| 5 | **CLI・拡張：知らせと案内** | ログインのあとの知らせ、401 の案内 | 3 |

## 却下した案

- **復旧キーで Master Key を直接包む**：ADR 0016 の 4 の C。Master Key はパスワードの変更と第 2 段の切り替えのたびに変わる
- **復旧キーに Secret Key を混ぜない（復旧キーだけで開ける）**：Secret Key を無くした利用者も取り戻せる。しかし、復旧キットの紙 1 枚で（パスキーが無ければ）アカウントを取り戻せ、サーバの DB と紙がそろえば開ける。Secret Key を無くしたときは緊急キットで備える
- **復旧キーを緊急キットに入れる**：紙は 1 枚で済むが、その 1 枚が漏れるとアカウントを取られる（7）
- **復旧キーを使っても作り直さない**：利用者の手間は減るが、使った紙を見た人が使い続けられる
- **復旧で 2 段階認証を飛ばす**：パスキーを無くした利用者も復旧キーだけで戻れるが、2 段階認証の意味が無くなる。パスキーを無くしたときは、ADR 0015 の復旧コードを使う
- **復旧キーを 256 ビットにする**：Secret Key と混ぜて 256 ビットになるので、表記を長くする理由が無い。Secret Key と同じ表記にそろえると、読み書きの規則と golden vector を共通にできる
- **CLI で復旧する**：パスキーの 2 つ目の要素の確かめと、新しい復旧キーを控える画面が WebUI にしか無い。復旧はめったに使わないので、WebUI の 1 か所にする
- **サーバの管理者が復旧を手伝う（管理者のリセット）**：Bitwarden の組織の Account Recovery の形。管理者がアカウントの鍵を開けることになり、ゼロ知識の境界が崩れる

## 今後

- チームの共有を設計するときに、組織の管理者による復旧を、ゼロ知識の境界の中でできるか（Bitwarden の Emergency Access の公開鍵の形）を決め直す
- Secret Key の作り直し（ADR 0016 の今後）と、復旧キーのラップの作り直しの関係
- Account Key の作り直し（ADR 0017 の 1-1）のあとも復旧キーを使い続けられるようにする形（1Password は、復旧キーそのものを key set の鍵で暗号化してサーバに置き、鍵を回してもコードを配り直さずに済ませている）
- 1Password のような、復旧を始める前の時間の制限（作ってから一定の時間は使えない、最近ログインしていたら止める）

## 参考

- [1Password Security Design（12.6 Recovery keys）](https://agilebits.github.io/security-design/1Password_Security_Design.pdf)、[1Password: About recovery codes](https://support.1password.com/recovery-codes/)、[1Password: Recovery code security](https://support.1password.com/recovery-code-security/)
- [Bitwarden: Forgot master password](https://bitwarden.com/help/forgot-master-password/)、[Bitwarden: Two-step login recovery code](https://bitwarden.com/help/two-step-recovery-code/)、[Bitwarden: Emergency access](https://bitwarden.com/help/emergency-access/)、[Bitwarden: Account recovery](https://bitwarden.com/help/account-recovery/)
- [Proton: Recovery phrase](https://proton.me/support/recovery-phrase)、[Proton: Account recovery methods](https://proton.me/support/set-account-recovery-methods)
- [Dashlane Security Principles & Architecture（4.3.1 Account Recovery Key）](https://www.dashlane.com/uploads/2021/07/Dashlane-Security-Principles-Architecture-20260903.pdf)
