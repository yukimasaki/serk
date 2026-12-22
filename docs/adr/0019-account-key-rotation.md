# 0019. Account Key の作り直し（全 Vault のローテーションと合わせた段階式の切り替え）

- 状態: 決定
- 日付: 2026-12-10
- 関連: [ADR 0012](0012-kdf-cost-upgrade-on-login.md)、[ADR 0013](0013-vault-key-rotation.md)、[ADR 0014](0014-browser-extension-scope-and-threat-model.md)、[ADR 0016](0016-account-lifecycle.md)、[ADR 0017](0017-passkey-prf-unlock-and-account-key.md)、[ADR 0018](0018-recovery-key.md)、#168

## 背景

ADR 0017 の 1 は、Vault Key を Account Key でラップし、Account Key を Master Key・PRF Wrap Key・復旧キーの鍵（ADR 0018）でそれぞれ包む鍵の階層（版 2）を決めた。Account Key はパスワードを変えても変わらないので、次の場合に守り直せない（ADR 0017 の 1-1）。

- 古いパスワードと Secret Key と、古いバックアップが漏れた。バックアップの Master Key のラップから Account Key を取り出せる
- 盗まれたパスキーと、パスキーを削除する前のバックアップがそろった。PRF のラップから Account Key を取り出せる
- 古い復旧キーと Secret Key と、古いバックアップがそろった

Account Key が漏れていれば、Vault Key のローテーション（ADR 0013）をしても、新しい Vault Key は同じ Account Key でラップされるので、漏れた Account Key で開ける。ADR 0017 の決定 5 で、版 2 を有効にする（`SERK_KEY_HIERARCHY_V2`）前に、Account Key の作り直しを入れると決めた。この ADR はその中身を決める。

満たすこと：

- 作り直しのあと、漏れた古い Account Key では、今の Vault Key も、そのあとに作る Vault Key も開けない
- 途中で止まっても（通信の切断、プロセスの終了、端末の電池切れ）、データが失われず、続きからやり直せる
- ほかの端末が追従できる
- サーバはゼロ知識のまま（Account Key も Vault Key も受け取らない）

### 何を作り直せば足りるか

古い Account Key を持つ人は、古い Account Key でラップした Vault Key を開ける。Vault Key を替えずに新しい Account Key でラップし直すだけでは、漏れた Account Key で（バックアップから）取り出した Vault Key で、今の暗号文を読める。したがって、**全 Vault の Vault Key のローテーション（ADR 0013）が要る**。新しい Vault Key を新しい Account Key でラップし、アイテムと履歴を新しい Vault Key で暗号化し直す。

作り直しの前の暗号文（バックアップの中のもの）は、古い鍵で読めるままである。これはローテーション（ADR 0013）と同じで、この ADR でも守らない（7）。

## 決定

### 1. 段階式：保留の Account Key を置き、Vault ごとにローテーションし、最後に確定する

全 Vault のアイテムを 1 つのトランザクションで暗号化し直すと、Vault が多い・大きいアカウントでは本文の上限と処理時間を超える。ADR 0013 の Vault ごとのローテーション（一時保存してから切り替える）をそのまま使い、Account Key の切り替えを前後に置く。

```text
1. 始める      POST /account/account-key/rotation
               新しい Account Key（保留）を今の Master Key で包んで置く。PRF・復旧キーのラップを消す。
               ほかのセッションを失効させる
2. Vault ごと  ADR 0013 のローテーション（開始・暗号化し直した暗号文・切り替え）
               新しい Vault Key を、保留の Account Key でラップする
3. 確定        POST /account/account-key/rotation/finalize
               全 Vault が保留の Account Key のラップになったら、保留を今の Account Key にする
```

- **Vault ごとの Account Key**：`vaults.account_key_id` を足し、その Vault の Vault Key をどの Account Key でラップしたかを持つ。版 2 への切り替え（ADR 0017 の 1）と Vault の作成で今の Account Key の ID を入れ、作り直しのあいだのローテーションの切り替えで保留の ID に替える
- **作り直しのあいだ**、アカウントには 2 つの Account Key がある。今の Account Key（`users.account_key_id`、`wrapped_account_key`）と、保留の Account Key（`users.pending_account_key_id`、`pending_wrapped_account_key`）。どちらも今の Master Key で包む
- **確定の条件**：そのユーザーのすべての Vault の `account_key_id` が保留の ID で、保留中のローテーション（`vault_rotations`）が無いこと。満たさなければ 409 `account_key_rotation_incomplete` で、まだの Vault の ID（`remaining`）を返す
- **確定**：1 つのトランザクションで、保留を今に移し（`account_key_id`・`wrapped_account_key` を置き換え、保留の列を空にする）、`master_key_generation` を 1 増やす（ほかの端末に知らせる。Master Key は変わらない）。WAL の切り詰め待ちを記録し、コミットのあとに切り詰める（ADR 0012 の 8。古い Account Key のラップを WAL に残さない）

ADR 0013 の 1 つのトランザクションにまとめる案と、新しい一括の API の案は、却下した案に書く。

### 2. 始める

`POST /api/v1/account/account-key/rotation`（普通のセッション。拡張用のセッションの範囲には入れない）。本文（`SecretJson`）：

| フィールド | 中身 |
|---|---|
| `current_auth_key` | 本人の確かめ（ADR 0016 の 2-5。パスキーがあれば step-up、`auth_epoch` の照合。PRF でログインしたセッションでも Auth Key を求める。ADR 0017 の 4） |
| `expected_account_key_id` | 今の Account Key の ID。違えば 409 `account_key_changed` |
| `expected_generation` | 保留の Account Key を包んだ Master Key の世代。違えば 409 `master_key_changed`。第 2 段の自動の切り替え（ADR 0012 の 6-2）はセッションも `auth_epoch` も変えないので、Auth Key の照合だけでは、古い Master Key で包んだ保留のラップを受け付けてしまう |
| `remove_passkeys` | 削除するパスキーの ID の並び（任意。下の 4） |
| `pending_account_key_id`、`pending_wrapped_account_key` | 新しい Account Key の ID と、今の Master Key で包んだもの |

サーバは 1 つの書き込みのトランザクションで次を行う。

0. step-up が要るかは、このトランザクションの中で、**手順 4 で消す前の**パスキーの数で決める（ADR 0016 の 2-5 の「確定の時点の数で決める」を、消す前の数と読む）。消したあとの数で決めると、パスワード・Secret Key・アクセストークンを持つ人が、全部のパスキーを `remove_passkeys` に入れて、2 つ目の要素なしで外せてしまう
1. 版 2 のアカウントで、作り直しの途中でない（保留の列が空）ことを確かめる。違えば 409 `key_hierarchy_changed`・`account_key_rotation_pending`
2. 保留中の Vault Key のローテーションがあれば 409 `rotation_pending`（今の Account Key でラップした新しい鍵を持っているため。確定するか取りやめてから始める）
3. 保留の列と、照らした世代（`users.pending_account_key_generation`）を書く。確定・Vault ごとのローテーションの開始でも、今の世代がこの値のままかを照らす（4 で第 2 段の切り替えを断るので変わらないはずだが、保険として照らす）
4. **PRF のラップ（`webauthn_credentials.prf_wrapped_account_key` など。ADR 0017 の 6）と、復旧キーの列と保留の列（ADR 0018 の 3）を消す**。どちらも古い Account Key を包んでいる。作り直しを始めるのは漏れを疑ったときなので、パスキーや復旧キーで古い Account Key を開く道を、確定を待たずに閉じる。消したあとは、作り直しを終えるまでパスキーでのロック解除と復旧キーは使えない。`remove_passkeys` に挙げたパスキーは、行ごと消す（ADR 0015 の 6 の削除と同じ）。ID はそのユーザーのものに限り、無い ID が 1 つでもあれば全体を 400 で断る。消したあとにパスキーが 0 個になれば、復旧コードも消す（2 つ目の要素を求めないアカウントに戻る）。そのときは、Vault のローテーションに入る前に、WebUI で新しいパスキーの登録を促す
   - **盗まれたパスキーは必ず削除する**：PRF Wrap Key は、認証器の PRF の出力（定数の入力に対して、クレデンシャルごとに決まる）・Secret Key・クレデンシャル ID から作る（ADR 0017 の 3）。同じクレデンシャルなら同じ鍵になるので、同じパスキーで PRF の解錠を有効にし直すと、前と同じ PRF Wrap Key になり、盗んだ認証器（と Secret Key）を持つ人が新しい Account Key も開ける。パスキーはログインの 2 つ目の要素としても残る。そこで WebUI は、始める画面でパスキーの一覧を出し、盗まれた・無くした疑いのあるパスキーを選ばせる。漏れの心当たりがパスキーなら、選ばずには進めない（［疑わしいパスキーは無い］を明示して選ぶ）
5. この要求のセッションを含め、そのユーザーのセッションをすべて失効させ（拡張用を含む）、この端末のために新しいセッションを作って返す（ADR 0016 の 2-4 の 6 と同じ。`second_factor_at` は写し、ADR 0017 の `login_credential_id` は NULL にする。ログインに使ったパスキーを手順 4 で消していても、新しいセッションがそのパスキーに結び付かないように）。保留中のログインと復旧の試み（ADR 0018 の `recovery_attempts`）も消し、認証の世代（`users.auth_epoch`、ADR 0016 の 2-3）を 1 進める（始める前に Auth Key を照らしたログインが、消したパスキーで 2 つ目の要素を求める保留中のログインやセッションを、このあとで作れないようにする。2026-12-10 追記）。漏れを疑ったときに、すでに始まったセッションを使い続けさせないため
6. WAL の切り詰め待ちを記録し、コミットのあとに切り詰める

WebUI は、Vault のローテーションに入る前に、`GET /account/master-kdf` の保留のラップを今の世代の Master Key で開けることを確かめる。WebUI は、始める前に「アカウントの鍵を作り直します。すべての Vault の中身を暗号化し直します。ほかの端末はログインし直しになり、パスキーでのロック解除と復旧キーは使えなくなります（終わったあとに設定し直してください）」と出す。パスワードも漏れた疑いがあれば、先にパスワードを変える（作り直しのあいだはパスワードを変えられない。4）。作り直しの途中でパスワードの漏れに気づいたときは、最後まで進めて確定し、パスワードを変えてから、もう一度作り直す（パスワードを知る人は、作り直しのあいだにログインして保留のラップを取れるため）。この手順は画面に文で出さず、利用者向けの文書（[docs/help/account-key-rotation.md](../help/account-key-rotation.md)）とエージェント向けの手順（[docs/agents/account-key-rotation.md](../agents/account-key-rotation.md)）に置き、設定の画面の「アカウントの鍵」の行から［ヘルプ］でリンクする（画面は操作だけにする。#224）

### 3. Vault ごとのローテーション

ADR 0013 の手順をそのまま使い、新しい Vault Key のラップに使う鍵を保留の Account Key にする。

- **開始**（`POST /vaults/{id}/rotation`）：本文の `key_hierarchy` は 2、`account_key_id` は保留の ID。サーバの照合（ADR 0017 の 1 の「書き込みで版を照らす」、`check_wrapping_key`）は、作り直しのあいだは保留の ID だけを受け付ける（今の ID は 409 `account_key_rotation_pending`。古い Account Key でラップした新しい鍵を作らないため）。受け付けた ID を `vault_rotations.account_key_id` に記録する。始める API は保留中のローテーションがあれば断る（2 の 2）ので、作り直しのあいだの保留中のローテーションは、どれも保留の ID のものになる
- **切り替え**（`POST /vaults/{id}/rotation/commit`）：記録した ID の照合を、次のとおりにする（ADR 0017 の 1 の 2026-12-10 の追記「版 2 で始めたものは、今の Account Key の ID と照らす」を、この ADR で置き換える）。作り直しのあいだは、記録した ID が `users.pending_account_key_id` と同じなら通す。作り直しの外では、`users.account_key_id` と同じなら通す。違えば 409 `rotation_stale`。通したら、記録した ID を `vaults.account_key_id` に入れる。作り直しの外（ふだんの版 2 の Vault のローテーション）でも同じく、記録した ID（今の Account Key の ID）を入れる
- **2 台で同じ Vault を進めない**：ADR 0013 の開始は、同じ Vault の保留中のローテーションを置き換える。作り直しのあいだに 2 台が同じ Vault の続きを同時に進めると、互いに置き換え合う。WebUI と CLI は、Vault ごとに `GET /vaults/{id}/rotation` で保留中のローテーションがあれば続きから送り、新しく始めない（ADR 0013 の 2 の 4）
- **Vault の作成**：作り直しのあいだは、保留の ID でラップしたものだけを受け付ける（今の ID は 409 `account_key_rotation_pending`）。作った Vault は最初から保留の Account Key になる
- **`PATCH /vaults/{id}` の `wrapped_key`**：作り直しのあいだは断る（409 `account_key_rotation_pending`）。ラップし直しはローテーションでだけ行う
- **Vault の削除**：今どおり。消した Vault は確定の条件から外れる
- アイテムの作成・更新は今どおり（その Vault の今の Vault Key と `key_epoch` で照らす。ADR 0013 の 1）。ローテーションを終えた Vault は新しい Vault Key で書く

### 4. 作り直しのあいだ断るもの

- パスワードの変更（ADR 0016 の 2）と第 2 段の切り替え（ADR 0012）は 409 `account_key_rotation_pending`。どちらも Master Key を替えるので、今と保留の 2 つの Account Key のラップを包み直すことになり、片方だけ包み直した状態を作りうるため。作り直しを確定するか取りやめてから行う。ログインのあとの第 2 段の自動の切り替え（ADR 0012 の 6-2）は見送る（クライアントは 409 を受けたら、今のコストのまま使う）
- PRF の解錠を有効にする（ADR 0017 の 2-1）と、復旧キーを作る（ADR 0018 の 4）は 409 `account_key_rotation_pending`。古い Account Key を包むラップを、確定の前に作らせない
- 復旧の完了（ADR 0018 の 5）も 409 `account_key_rotation_pending`（復旧キーは始めるときに消すので、通常は始める段で 401 になる。保険として照らす）
- ADR 0012 の 5-2 と ADR 0016 の 2-4 の 2 は、版 2 ではローテーションを照らさない（ADR 0017 の 1 の 2026-12-10 の追記）。そこに、作り直しのあいだは 409 `account_key_rotation_pending` で断る照合を足す（実装は `check_switch_preconditions`）

### 5. 途中で止まったとき・取りやめ

- **続き**：`GET /account/master-kdf`（ADR 0012 の 3、ADR 0017 の 5）の応答に `pending_account_key_id` と `pending_wrapped_account_key` を足す。クライアントは、パスワードでログインしたら今の Master Key で保留の Account Key を開き、`vaults.account_key_id`（差分同期の Vault の行に足す）が保留の ID でない Vault を、続きからローテーションする。ADR 0013 の 2 の 4 のとおり、Vault ごとの保留中のローテーションも続きから送れる。最後に確定する
- **ほかの端末**：作り直しのあいだにログインした端末は、今と保留の 2 つの Account Key を開き、Vault ごとに `account_key_id` で選んで Vault Key を開く。続きは、作り直しを始めた端末でなくても行える
- **確定の本文**：`POST /account/account-key/rotation/finalize`（普通のセッション。拡張用のセッションの範囲には入れない）の本文は `{ "pending_account_key_id", "expected_generation" }`。保留の ID が今の保留と違えば 409 `account_key_changed`（取りやめて別の端末が始め直したあとに、古い試みのまま確定させない）。応答は新しい `master_key_generation` と `account_key_id`
- **取りやめ**（`DELETE /account/account-key/rotation`、普通のセッション、本文は `{ "pending_account_key_id" }`）：まだ 1 つも Vault が保留の Account Key になっていない（`vaults.account_key_id` に保留の ID が無く、保留の ID で始めたローテーションも無い）ときだけ受け付け、保留の列を空にする。1 つでも切り替えたら、取りやめは 409 `account_key_rotation_started` で、前に進めて確定するしかない（戻すには、切り替えた Vault を古い Account Key でもう一度ローテーションすることになり、作り直しの目的に反する）。消した PRF と復旧キーのラップは、取りやめても戻らない
- **PRF でのログイン**（ADR 0017 の 4）：作り直しのあいだは PRF のラップが無いので、パスキーだけではログインできない（403 `prf_not_enabled`）。マスターパスワードでログインする

### 6. サーバに置くもの

| 列 | 中身 |
|---|---|
| `users.pending_account_key_id`、`users.pending_wrapped_account_key` | 作り直しの保留の Account Key。作り直しの途中でなければ NULL |
| `users.pending_account_key_generation` | 保留のラップを包んだ Master Key の世代（2 の 3） |
| `vaults.account_key_id` | その Vault の Vault Key をラップした Account Key の ID。版 1 のアカウントでは NULL。版 2 への切り替えで今の ID を入れる |

- **DB の制約**：「版 2 なら `account_key_id` と `wrapped_account_key` がある」「保留の列はそろって NULL かそろって値がある」「保留の列は版 2 でだけ」を、この ADR で足す保留の列の `CHECK` に書く（`pending_account_key_id`・`pending_wrapped_account_key`・`pending_account_key_generation` の 3 つをそろって NULL かそろって値がある、とする。まだ足していない列は参照できないので、`CHECK` は最後に足す列に付ける）。SQLite は `ALTER TABLE ... ADD COLUMN` に、ほかの列も参照する `CHECK` を付けられる（`users` を作り直さなくてよい）。足した `CHECK` は既存の行にも当てて確かめる（版 1 の行は満たす。版 2 の行は段取りの 3 の実装が 3 つの列を同じ書き込みで書いている）。実装の PR で、サーバが同梱する SQLite の版で確かめ、migration のテストに違反する UPDATE が断られることを入れる。PostgreSQL（ADR 0002 の拡張）では表の `CHECK` 制約で同じことを書ける。サーバのコードは今どおり列を同じ書き込みで書くので、制約は実装の誤りを止める保険である
- **版 2 への切り替えの試みの数**（ADR 0017 の 1 の一時保存）：1 つのアカウントの `key_hierarchy` の試み（`attempt_id`）は 3 つまでにする。4 つ目を預けるときは、いちばん古い試み（`created_at` の最小）の行を同じトランザクションで消す。断る形にすると、止まった試みが 24 時間残るあいだ切り替えられなくなるため

### 7. 守るものと、守らないもの

守るもの：

- 確定のあと、古い Account Key では、今のどの Vault Key も開けない（全 Vault をローテーションし、新しい Vault Key は新しい Account Key でだけラップしてある）
- 始めた時点で、パスキーと復旧キーで古い Account Key を開く道を閉じ、ほかのセッションを失効させる

守らないもの：

- **作り直しの前の暗号文**：バックアップの中の暗号文は、古い鍵で読める（ADR 0013 と同じ）。作り直しで守れるのは、作り直しのあとの DB の中身と、そのあとのデータ
- **作り直しのあいだ**：まだローテーションしていない Vault は、古い Account Key で開ける。作り直しは、できるだけ早く最後まで進める。WebUI は、作り直しのあいだ、設定の画面とログインのあとに「アカウントの鍵の作り直しが途中です（残り n 個の Vault）」と出し、続きを促す
- **古い Master Key のラップ**：古いバックアップには、古い Master Key で包んだ古い Account Key がある。古いパスワードと Secret Key が漏れていれば、そこから古い Account Key を取り出せるが、確定のあとは古い Account Key で開けるものが無い
- **端末のマルウェア**：作り直しの操作をしている端末のメモリは、新しい Account Key も持つ
- **残したパスキー**：盗まれたパスキーを削除せずに残し、PRF の解錠を有効にし直すと、新しい Account Key も開かれる（2 の 4）。始める画面で疑わしいパスキーを削除させるのは、このため
- **作り直しのあいだのパスワード**：パスワードを知る人は、作り直しのあいだにログインし、保留の Account Key のラップを取って開ける。パスワードの漏れを疑うときは、先にパスワードを変える（2）
- **ログインし直した直後の端末**：CLI は、捨てた（作り直しで今でなくなった・取りやめた）Account Key の ID を `account.json` に控え、サーバが出し直しても受け付けない。`account.json` を作り直した端末（初めてのログイン、`serk purge` のあとのログイン）には比べる控えが無いので、サーバが古い Account Key を出し直すのを見分けられない
- **拡張の控え**：拡張は、Account Key の今の ID・保留の ID・捨てた ID を、アカウントの記録とは別に、サーバと `account_id` ごとに控える。ログアウトと、記録を作り直すログイン（常駐エージェントにつなぐ形、承認でのログイン）のあとも残し、［この端末から削除］で消す。残る制約は CLI と同じ（控えの無い端末では見分けられない）
- **WebUI の控えの無いブラウザ・新しい ID しか見ていないブラウザ**：WebUI も、Account Key の今の ID・保留の ID・捨てた ID をアカウントごとにブラウザ（`localStorage`）に控え、サーバが捨てた ID を今か保留として返したら、鍵を開く前に断る（ログイン、ロック解除、PRF でのログインとロック解除、復旧キー、同期）。控えに ID があるのに、サーバが鍵の階層を版 1 と返したときも断る（版 2 のアカウントは版 1 に戻らない。CLI と拡張も同じ）。控えを進めるのは、Master Key のラップを開けて ID を AAD で確かめたときと、この端末が作り直しの確定・取りやめ、版 2 への切り替えを終えたときだけ。PRF と復旧キーのラップで開いただけの ID やサーバの申告では進めない（v1 のラップの AAD には Account Key の ID が入っておらず、嘘の ID で正しい ID を捨てさせられるため。AAD に ID の入る v2 は ADR 0017 の 1）。捨てた ID は新しいものから 32 件まで控える。残る制約は次のとおり
  - Master Key のラップも、パスワードと KDF の世代が作り直しの前と同じあいだは、「古い ID ＋ 古いラップ」の組で開く。作り直しのあとの新しい ID しか見ていないブラウザは、この組を正規の作り直しと見分けられず、控えが古い ID に進む（新しい ID のほうを捨てる）。ID の照合だけでは防げない

### 8. クライアント

- **WebUI**：アカウントの設定に［アカウントの鍵を作り直す］。手順は 2 の確認 → 始める → Vault ごとのローテーション（ADR 0013 の 4 の WebUI の手順。進み具合を Vault の数とアイテムの数で出す）→ 確定。鍵束は、段取り 2 の保留と確定の Account Key（`create_account_key`・`commit_account_key`）を、作り直しにも使う。作り直しのあいだは、今の Account Key（Vault を開く）と保留の Account Key（新しい Vault Key をラップする）の 2 つを持つ
- **CLI**：`serk account rotate-key`。同じ手順で、途中で止まったら続きから行う。パスキーのあるアカウントでは step-up が要るので、ADR 0016 の 5-3 と同じく WebUI に案内する
- **CLI のオフラインの解錠**：CLI は、世代ごとに今の Account Key のラップを `account.json` に控えている（ADR 0017 の 1 の「端末の手元の控え」）。始める API は世代を進めないので、作り直しのあいだは、同じ世代の控えに保留の Account Key のラップと ID も持ち、キャッシュの Vault ごとの `account_key_id` で選んで開く。保留のラップの控えは、保留の ID でラップした Vault をキャッシュに入れるのと同じ書き込みで保存する（ADR 0017 の 1 の「同じ世代のキャッシュと組で保存する」と同じ。片方だけ保存して止まると、オフラインでその Vault を開けない）。確定で世代が進んだら、新しい世代の控え（今の Account Key だけ）に移り、古い世代の控えは ADR 0012 の 6-1 のとおり消す。エージェントの方式で預け直すときも、Vault ごとの `account_key_id` で選ぶ
- **Chrome 拡張**：作り直しはしない。作り直しのあいだにロックを解いたときは、Vault ごとの `account_key_id` で、今か保留の Account Key を選んで開く。確定で世代が進んだら、ADR 0014 のとおり解錠し直す

### 9. 実装の段取り

ADR 0017 の段取り（9）の 3a にあたる。版 2 を有効にする（`SERK_KEY_HIERARCHY_V2`）のは、この段取りのクライアントまでそろってから。

| 順 | PR | 触るもの | 前に要るもの |
|---|---|---|---|
| 1 | **ADR 0019**（この文書） | `docs/adr` | ADR 0017 |
| 2 | **サーバ：作り直し** | migration（`users` の保留の列と `CHECK`、`vaults.account_key_id`、試みの数の上限）、2〜6 の API と照合 | ADR 0017 の段取りの 3（PR #186） |
| 3 | **WebUI と CLI：作り直し、作り直しのあいだの追従** | 鍵束の 2 つの Account Key、Vault ごとの `account_key_id` で選ぶこと | 2、ADR 0017 の段取りの 4 |
| 4 | **拡張：作り直しのあいだの追従** | Vault ごとの `account_key_id` で選ぶこと | 2 |

- ADR 0017 の段取りの 6（PRF）と ADR 0018 の段取り（復旧キー）のサーバは、2 で足す「作り直しのあいだは 409」を入れる

## 却下した案

- **Vault Key を替えずに、新しい Account Key でラップし直すだけ**：処理は軽いが、古い Account Key で取り出した Vault Key で、今の暗号文を読める。守り直しにならない
- **全 Vault のローテーションと Account Key の切り替えを 1 つのトランザクションにまとめる**：途中の状態が無く分かりやすいが、全アイテムと全履歴の暗号文を一度に送ることになり、本文の上限（ADR 0013 の却下した案「1 回のリクエストで全部を置き換える」）と処理時間を超える
- **作り直し専用の一括の一時保存の API を新しく作る**：ADR 0013 の Vault ごとの一時保存とほぼ同じものをもう 1 つ作ることになる。Vault ごとのローテーションに、ラップする Account Key を選ばせるだけで済む
- **PRF と復旧キーのラップを、確定のときに消す**：作り直しのあいだもパスキーでロックを解けるが、パスキーや復旧キーの漏れを疑って作り直すとき、その道を確定まで開けておくことになる。確定の前の Account Key は、まだローテーションしていない Vault を開ける
- **作り直しのあいだもパスワードの変更を受け付け、2 つの Account Key のラップを包み直す**：パスワードと Account Key の両方を急いで替えたい場面では便利だが、2 つのラップの片方だけを包み直した状態の照合が増える。パスワードを先に変えてから作り直す順にする
- **Account Key のラップを公開鍵で包む形（Bitwarden の PRF の形）にして、作り直しのときにパスキーなしで PRF のラップを作り直す**：作り直しのあとにパスキーを設定し直す手間は無くなるが、ADR 0017 の決定 3 で対称鍵で包む形に決めた。漏れを疑って作り直すときは、パスキーも登録し直すのが安全でもある
- **版 2 の列の制約をトリガで置く**：`CHECK` と同じことを断れるが、PostgreSQL に移すときに書き直しになり、制約が表の定義から読み取れない。`ADD COLUMN` の `CHECK` で足りる
- **版 2 への切り替えの試みが 3 つを超えたら断る**：行の数は抑えられるが、止まった試みが 24 時間残るあいだ、その利用者が切り替えられなくなる

## 今後

- 古い Account Key と古い Vault Key で暗号化されたバックアップの扱い（運用の文書。作り直しのあと、それより前のバックアップを消すよう案内する。ADR 0012 の 8 と同じ）
- チームの共有（X25519 の鍵の組を Account Key に結び付ける。ADR 0017 の 1）を入れたあとの作り直し（共有の相手に渡したラップの作り直し）
