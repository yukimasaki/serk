# 0018. マスターパスワードを忘れたときの復旧キー（Account Key に復旧キーのラップを足す）

- 状態: 提案
- 日付: 2026-12-10
- 関連: [ADR 0003](0003-zero-knowledge-crypto-and-key-derivation.md)、[ADR 0012](0012-kdf-cost-upgrade-on-login.md)、[ADR 0015](0015-passkey-second-factor.md)、[ADR 0016](0016-account-lifecycle.md)、[ADR 0017](0017-passkey-prf-unlock-and-account-key.md)、[#163](https://github.com/yukimasaki/serk/issues/163)、[#165](https://github.com/yukimasaki/serk/issues/165)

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
- 表記は Secret Key と同じ規則（ADR 0003 の 2-1。RFC 4648 の base32 で 26 文字、5 文字ずつ `-` で区切る）にし、先頭に種類を示す `RK-` を付ける（`RK-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X`）。読むときは `RK-` の有無を問わないが、Secret Key の入力欄に `RK-` で始まる値を入れたら「これは復旧キーです」と出す（取り違えを見つけるため）。`serk-core` の `secret_key` モジュールの base32 の読み書きを共通にして使う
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

### 3. サーバに置くもの

`users` に列を足す（新しい migration）。

| カラム | 中身 |
|---|---|
| `users.recovery_wrapped_account_key` | Recovery Wrap Key で Account Key を包んだエンベロープ。NULL なら復旧キーは無い |
| `users.recovery_key_id` | 復旧キーの ID |
| `users.recovery_account_key_id` | 包んだ Account Key の ID（ADR 0017 の `account_key_id`） |
| `users.recovery_verifier` | `SHA-256("serk/v1/recovery-verifier" ‖ users.public_id ‖ Recovery Auth Key)` |
| `users.recovery_created_at` | 作った時刻 |
| `users.recovery_used_at`、`users.recovery_used_device` | 最後に使った時刻と端末の名前（5） |

- 検証子は SHA-256 1 回でよい。Recovery Auth Key は 256 ビットの値で、総当たりできない（復旧コードの保存と同じ考え方。ADR 0015 の 5）
- サーバが受け取るのは、ラップ（暗号文）と Recovery Auth Key だけで、復旧キー・Secret Key・Recovery Wrap Key・Account Key は受け取らない

### 4. 作る・作り直す・無効にする

| メソッドと route | 認証 | すること |
|---|---|---|
| `GET /account/recovery-key` | 普通のセッション | 有無、作った日、最後に使った日 |
| `PUT /account/recovery-key` | 普通のセッション＋本人の確かめ | 作る・作り直す。本文（`SecretJson`）は `{ "current_auth_key", "recovery_key_id", "recovery_wrapped_account_key", "account_key_id", "recovery_auth_key" }` |
| `DELETE /account/recovery-key` | 普通のセッション＋本人の確かめ | 無効にする。列を NULL にする |

- **本人の確かめ**：ADR 0016 の 2-5 と同じ（`current_auth_key` の照らし直し、パスキーがあれば step-up、`auth_epoch` の照合）。PRF でログインしたセッション（ADR 0017 の 4）でも Auth Key を求める。復旧キーは、パスワードを飛ばしてアカウントを取り戻す手段なので、パスワードを知る人にだけ作り替えさせる
- **Account Key の ID を照らす**：書き込みのトランザクションで、本文の `account_key_id` が今の `users.account_key_id` と同じかを確かめる（ADR 0017 の 2-1 と同じ。違えば 409 `account_key_changed`）
- **作る手順（WebUI）**：Account Key を開いた状態で、復旧キーを作り、2 の導出でラップと Recovery Auth Key を作る。送る前に、作ったラップを開けることを確かめる。成功したら復旧キーを一度だけ出し、利用者が控えたことを確かめるまで画面を閉じさせない（ADR 0015 の 5 の復旧コードと同じ）。控えの方法は 7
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
  │                                                  パスキーがある → 202 保留（ADR 0015 の 2 と同じ形）
  │（202 なら、パスキーか復旧コードで 2 つ目の要素を通す）
  │ Account Key を開き、新しいパスワードで Master Key を作り、Account Key を包み直す
  │ 新しい復旧キーを作り、包む
  │ POST /auth/recovery/complete ──────────────────▶ 1 つのトランザクションで入れ替え
  │◀─────────────────────────────────────────────── 新しいセッションのトークン
  │ 新しい復旧キーを出す
```

- **始める**：`POST /auth/recovery/start`（認証なし。本文は `{ "email", "recovery_auth_key" }`、`SecretJson`）。メールアドレスの無いアカウント、復旧キーの無いアカウント、合わない値には、同じ 401 を返す。照合は SHA-256 1 回なので、アカウントの有無で処理時間はほとんど変わらないが、無いアカウントでもダミーの値で同じ計算をする。失敗は、メールアドレスごと（ログインの `LoginLimiter` と同じ枠）とサーバ全体で数えて絞る
- **2 つ目の要素**：パスキーを登録したアカウントでは、ログインと同じく 2 つ目の要素（パスキーか、ADR 0015 の 5 の復旧コード）を求める（ADR 0015 の 2 の保留中のログインと同じ仕組みに `purpose = recovery` を足す）。復旧キーと Secret Key だけで 2 段階認証を飛ばせると、緊急キットと復旧キーを手に入れた人が、パスキーを持たずにアカウントを取れる。パスキーも復旧コードも無くした利用者は、復旧キーでも取り戻せない（ADR 0016 の 4-2 の消して作り直す道になる）
- **応答**：通ったら、`recovery_wrapped_account_key`、第 1 段の情報（`kdf-params` と同じ）、今の第 2 段の目標、`master_key_generation`、`account_key_id` と、この復旧だけに使う `recovery_id`・`recovery_secret` を返す。トークンはまだ出さない
- **新しいパスワード**：クライアントは Account Key を開き、新しいマスターパスワードで第 1 段・第 2 段を導出する（`kdf_salt` と `base_cost` は変えない。第 2 段は ADR 0016 の 2-2 の表のとおり）。新しい Master Key で Account Key を包み直し、送る前に開けることを確かめる
- **復旧キーは使い捨て**：同じ要求の中で新しい復旧キーを作って包み、古いものと置き換える。使った復旧キーを残すと、印刷した紙を見た人が、次の忘れたときまで使い続けられるため。新しい復旧キーは、完了のあとに一度だけ出す（4 の作る手順と同じ画面）。利用者が控える前に画面を閉じても、復旧はもう済んでいるので、「新しい復旧キーを控えないと、次にパスワードを忘れたときに使えません」と出し、設定の画面から作り直せるようにする
- **完了**：`POST /auth/recovery/complete`（本文は `{ "recovery_id", "recovery_secret", "new_auth_key", "master_kdf", "expected_generation", "wrapped_account_key", "account_key_id", "new_recovery": { "recovery_key_id", "recovery_wrapped_account_key", "recovery_auth_key" } }`）。サーバは、新しい検証子を書き込みのロックの前に計算し（ADR 0016 の 2-4）、1 つのトランザクションで次を行う
  1. 復旧が有効（10 分で切れる、1 回だけ）で、検証子が始めたときのまま（`recovery_key_id` が同じ）かを確かめる
  2. ADR 0016 の 2-4 の 1〜7 のうち、本人の確かめ以外をすべて行う（検証子の層の照合、`auth_epoch` を 1 増やす、`users.wrapped_account_key` を置き換える、第 2 段のパラメータを書いて世代を 1 増やす、すべてのセッションと保留中のログインを失効させる、WAL の切り詰め待ちを記録する）。版 2 では Vault のラップは変わらない
  3. 復旧キーの列を新しいものに置き換え、`recovery_used_at` と `recovery_used_device` を書く
  4. 新しいセッションを作り、トークンを返す（`second_factor_at` は、2 つ目の要素を通したときに入れる）
- **途中で止まったとき**：完了のコミットの前なら、何も変わっていない（古いパスワードはまだ忘れたまま、復旧キーも使える）。コミットのあと応答を受け取れなかったら、新しいパスワードでログインし直す。新しい復旧キーは受け取れていないので、設定の画面で作り直す
- **CLI**：`serk login` の 401 の案内（ADR 0016 の 4-1）に、WebUI の復旧の画面を足す。CLI からは復旧しない。復旧したあとは、CLI もログインし直しになる（すべてのセッションを失効させるため）

### 6. 使ったことを知らせる

serk はメールを送らない（ADR 0016 の 3-1）。サーバに記録し、ログインしたクライアントが出す。

- `GET /account`（ADR 0016 の 3-3）の応答に `recovery_used_at` と `recovery_used_device` を足す
- WebUI・CLI・拡張は、ログインしたあと、まだこの端末で知らせていない `recovery_used_at` があれば、「<日時> に <端末の名前> から、復旧キーでマスターパスワードが再設定されました。心当たりが無ければ、すぐにパスワードを変え、復旧キーを作り直してください」と出す。知らせた時刻は、ADR 0016 の 3-3 の確認済みの版番号と同じく `account_id` を鍵にして端末に残す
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
