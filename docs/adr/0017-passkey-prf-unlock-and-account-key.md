# 0017. パスキーの PRF 拡張で、マスターパスワードなしにデータを開く（Account Key を足す）

- 状態: 決定
- 日付: 2026-12-10
- 関連: [ADR 0003](0003-zero-knowledge-crypto-and-key-derivation.md)、[ADR 0006](0006-aead-cipher-xchacha20-poly1305.md)、[ADR 0012](0012-kdf-cost-upgrade-on-login.md)、[ADR 0013](0013-vault-key-rotation.md)、[ADR 0014](0014-browser-extension-scope-and-threat-model.md)、[ADR 0015](0015-passkey-second-factor.md)、[ADR 0016](0016-account-lifecycle.md)、[ADR 0023](0023-extension-passkey-prf-unlock.md)（提案。拡張での利用。#233）、#168、#163、#154、#167

## 背景

ADR 0015 で足すパスキーは、ログインの 2 つ目の確かめにだけ使い、鍵の導出には関わらない（ADR 0015 の 1）。そのため、パスキーを登録しても、データを開くにはマスターパスワードと Secret Key が要る。ADR 0015 は、PRF 拡張で鍵を包む案を「却下した案」に置き、「今後」に別の ADR で決めるとした。#168 の合格ラインは次のとおり。

- PRF に対応したパスキーを登録したブラウザでは、マスターパスワードを入れずに、パスキーだけでログインしてデータを開ける
- パスキーを無くしても、マスターパスワードと Secret Key でこれまでどおり開ける
- サーバは、パスキーが無いとデータを読めない（ゼロ知識の境界を崩さない）
- PRF に対応しない認証器では、今までどおりマスターパスワードを求める

2 つ目の「パスキーを無くしても」は、ADR 0015 の 2 段のログインを変えない前提で読む。登録したパスキーをすべて無くした利用者は、マスターパスワードと Secret Key に加えて、未使用の復旧コード（ADR 0015 の 5）でログインし、Master Key で包んだ Account Key を開く。この道を実装の検証に入れる（9）。

利用者が目指す使い方は、Windows 11 の Chrome で WebUI を開き、Windows Hello の PIN だけでログインしてデータを開くこと（#154・#167・#168 がそろった形）。

### PRF 拡張

WebAuthn の PRF 拡張（[Web Authentication Level 3 の 10.1.4](https://www.w3.org/TR/webauthn-3/#prf-extension)）は、認証器が持つクレデンシャルごとの秘密と、RP が渡した入力（salt）から、32 バイトの値を返す。CTAP の `hmac-secret` 拡張の上に作られている。同じクレデンシャルと同じ入力なら、何度呼んでも同じ値が返り、クレデンシャルの外では値を作れない。この値から鍵を作り、データの鍵を包んでおけば、パスキーで確かめるだけで鍵を取り出せる。

### 認証器とブラウザの対応（2026-12-10 に確かめた状態）

| 認証器 | PRF | 条件・版 | 確かさ |
|---|---|---|---|
| Windows Hello × Chrome（認証） | 使える | Windows 11 24H2・25H2 の 2026 年 2 月の更新（ビルド 26x00.7840）以降と報告がある。Microsoft の文書・リリースノートに PRF の記述は無い | 推測（利用者の報告と、Bitwarden の開発者が PR に書いた「Windows Hello supports PRF」） |
| Windows Hello × Chrome（登録） | 使える | Chrome 147 以上で、Windows の WebAuthn API が v8 以上（`pPRFGlobalEval`）。登録の `create()` で `prf.eval` を渡さないと、Windows Hello は PRF に対応していると返さない | API と Chrome のコードは確かめた。Windows Hello の挙動は Bitwarden の PR による |
| Windows Hello（23H2、Windows 10） | 不明 | 資料が無い | 未確認 |
| Google パスワード マネージャー | 使える | Android は 2023 年より前から。デスクトップの Chrome もクライアントのコードが PRF を返す（版は不明） | Android は確かめた。デスクトップは推測 |
| スマホ（ハイブリッド）：iPhone | 使える | iOS 18.4 以上。18.0〜18.3 で作った値は 18.4 以降で戻せない。2026 年 4 月にも値がずれた報告がある | Apple の回答で確かめた。残るずれは未確認 |
| スマホ（ハイブリッド）：Windows の Chrome から | Windows 次第 | Windows の API が v7 以上なら、Chrome はハイブリッドを Windows に任せる | 振り分けはコードで確かめた。PRF が通るかは推測 |
| セキュリティキー（YubiKey 5・Bio など hmac-secret 対応） | 使える | Chrome 116 以上。Windows では Windows の API を通す | 確かめた |
| Chrome 拡張のページから Web の RP ID で呼ぶ | 呼べる | Chrome 122 以上で、`https://<RP ID>` へのホスト権限を持つ拡張。RP ID が親ドメインのときは、Chromium 149 以降ではそのドメインへの権限が要る | RP ID も PRF も、仮想認証器で確かめた（2026-12-23 追記、#233。Chromium 145〜159 の 6 つの版）。実物の認証器は未確認 |

ここから、この ADR は次を前提にする。

- 利用者の使い方（Windows 11 の Chrome と Windows Hello）は、Windows と Chrome を新しくすれば動く見込みが高いが、Microsoft が約束した機能ではない。PRF が使えない環境でも、今のログインがそのまま使えることを崩さない
- 同じ種類の認証器でも、OS とブラウザの版で PRF が使えるかが変わる。使えるかは、実際に呼んで値が返ったかで決める（2-2）
- 同じクレデンシャルでも、PRF の値が変わる不具合が報告されている（iPhone のハイブリッド）。値が変わると PRF のラップは開けなくなるので、マスターパスワードの道を必ず残す（4）

Bitwarden の「パスキーでログイン」は、PRF の値から作った対称鍵で PRF 用の秘密鍵を包み、その公開鍵で User Key（アカウントの鍵）を包む。サーバには、公開鍵で包んだ User Key、対称鍵で包んだ秘密鍵、User Key で包んだ公開鍵を置く。User Key をローテーションするときは、PRF を有効にしたすべてのパスキーについて、公開鍵で包み直したものを求める。PRF に対応しないパスキーでもログインはでき、そのあとマスターパスワードで解錠する。

### 今の鍵の階層

- 第 1 段 `prk1 = HKDF-Extract(salt = Secret Key, IKM = Argon2id(マスターパスワード, kdf_salt, base_cost))` から Auth Key を、第 2 段から Master Key を作る（ADR 0012 の 1）
- Vault Key は Vault ごとに Master Key で直接ラップする（`vaults.wrapped_key`）。Account Key のような中間の鍵は無い（ADR 0012 の却下した案）
- Master Key は、マスターパスワードの変更（ADR 0016 の 2）と第 2 段の切り替え（ADR 0012）のたびに変わり、そのたびに全 Vault のラップを作り直す

### #163 との重なり

ADR 0016 の 4 は、復旧キーを「E. Account Key を足す」形で別の ADR に決めるとした（#163）。復旧キーも PRF も「パスワードを知らない利用者が、別の秘密で鍵を取り出す」仕組みで、同じ問題を抱える。

- Master Key を直接包むと、Master Key が変わるたびに包み直しが要る。包み直すには、その秘密（復旧キー、パスキーの PRF の出力）がその場に要る。パスワードの変更は利用者の操作だが、第 2 段の切り替えはログインのときに自動で起きる（ADR 0012）。登録したすべてのパスキーをその場にそろえることはできない（ADR 0016 の 4 の C が採れない理由と同じ）
- パスワードの変更と第 2 段の切り替えで変わらない中間の鍵（Account Key）を置き、それを Master Key・復旧キー・PRF のそれぞれで包めば、この問題は消える

そこでこの ADR は、#163 と #168 の両方の土台として Account Key を足し（決定の 1）、その上に PRF による解錠を載せる（決定の 2〜8）。復旧キー（#163）は、この ADR の Account Key に復旧キーのラップを 1 つ足す形で、別の ADR に書く。

## 決定

### 1. Account Key を足す（#163 と共通の土台）

```text
マスターパスワード + Secret Key ─(第 1 段・第 2 段)─▶ Master Key ─┐
パスキーの PRF の出力（+ Secret Key。3）──────────▶ PRF Wrap Key ─┼─ ラップ ─▶ Account Key ─ ラップ ─▶ Vault Key ─▶ アイテム
復旧キー（#163。別の ADR）─────────────────────────▶ Recovery Wrap Key ─┘
```

- **Account Key**：アカウントごとに 1 つの 32 バイトの乱数。クライアントが作り、サーバには送らない。Vault Key は Account Key でラップする
- **Master Key のラップ**：`users.wrapped_account_key`（Master Key で Account Key を包んだエンベロープ）。パスワードの変更と第 2 段の切り替えは、このラップ 1 つを作り直すだけになり、全 Vault のラップし直しは要らなくなる
- **AAD**：`record_kind` に `account_key`（Master Key のラップ。`item_id` に Account Key の ID を入れる）と `account_key_prf`（PRF のラップ。`item_id` にクレデンシャル ID を base64url（パディングなし）で入れ、別のクレデンシャルのラップへの差し替えを見つける）を足す。Account Key の ID は 16 バイトの乱数の小文字の 16 進（32 文字）にする（2026-12-10 追記、実装は `serk_core::account_key`）。`vault_id` は空にする。Vault Key のラップ（`vault-key`）の AAD は変えない。どの鍵でラップしたかは、アカウントの鍵の階層の版（下）で決める
- **PRF と復旧キーのラップの v2**（2026-12-22 追記、#330）：上の `account_key_prf` と、ADR 0018 の 2 の `account_key_recovery` の AAD には、Account Key の ID が入っていない（v1）。サーバが「今の ID ＋ 古いラップ」を組にして返すと、クライアントは作り直し（1-1）で捨てたはずの Account Key を、今の ID の鍵として受け取る。古い Account Key が漏れていると、そのあとに作る Vault とローテーションの鍵を開かれる。そこで、AAD の `vault_id` に Account Key の ID を入れ、`record_kind` を `account_key_prf_v2`・`account_key_recovery_v2` に分けた v2 を足す。`item_id`、鍵の導出（3、ADR 0018 の 2）、エンベロープの書式は変えない
  - **新しく作るラップは v2 だけ**。v1 は、設定し直しが済むまで読む。v1 を読む処理は、そのあとに消す
  - **見分け方**：エンベロープに形式の番号は無い。v2 の AAD で開き、失敗したら v1 の AAD で開く。どちらで開けたかはクライアントが決め、サーバの申告（6 の `prf_wrap_format`）は使わない
  - **v2 を作ってよいのは、ID を確かめた Account Key だけ**：`serk-wasm` の鍵束が、Account Key と一緒に「ID を確かめたか」を持ち、確かめていなければ v2 のラップを作る操作を断る。確かめたことになるのは、Master Key のラップか v2 のラップから開いたとき、この端末が鍵と ID を作って確定したとき（版 2 への切り替え、作り直し）、PRF で開いた鍵束に、Master Key のラップで同じ鍵だと確かめて Master Key を移したとき。v1 のラップから開いただけの鍵は、サーバが返した ID を付けただけなので、確かめたことにならない
  - **v1 で開けたラップを、自動で v2 に包み直さない**：「今の ID ＋ 古いラップ」を返されたときに、古い鍵を今の ID の v2 として固定してしまうため。WebUI が、マスターパスワードを入れて設定し直すよう案内する。設定し直しは 2-1 の有効にする操作と同じで、ラップを置き換える。パスキーで開いたセッションでは、包む前に Master Key のラップを開き、鍵束の鍵と同じことを確かめる。マスターパスワードの変更（ADR 0016 の 2）でも、新しい Master Key で包み直す前に同じ確かめをする
  - **残る制約**：v1 を読むあいだは、サーバが古い v1 のラップを返す攻撃は止まらない（開けはするが、v2 にはならない）。「古い ID ＋ 古いラップ」の組は v2 の AAD でも開くので、控え（ADR 0019 の 7）で断る
  - **戻せない更新**：v2 のラップを作ったあとで WebUI を v1 しか知らない版に戻すと、パスキーでのロック解除と復旧キーが使えない（マスターパスワードは使える）。更新の前に DB のバックアップを取る（[serk-server をコンテナで動かす](../server-container.md)の「版を上げる」）
- **鍵の階層の版**：`users.key_hierarchy`（`1` = Master Key が Vault Key を直接ラップ、`2` = Account Key を挟む）。版 2 への切り替えは、ADR 0012 の第 2 段の切り替えと同じ仕組み（全 Vault のラップを 1 つのトランザクションで置き換える、預けたラップの一時保存、`master_key_generation` を 1 増やしてほかの端末に知らせる）で行う。一時保存の `purpose` に `key_hierarchy` を足す（ADR 0016 の 2-4）。2 台の端末が同時に切り替えると、それぞれ別の Account Key を作るので、`purpose` と世代だけでは預けたラップを見分けられない。そこで、試みを見分ける ID（一時保存の `attempt_id` の列）を主キーに入れ、確定では同じ試みの行だけを使う。試みの ID には、切り替えのたびにクライアントが乱数で作る新しい Account Key の ID（`account_key_id`）を使う（預ける要求と確定の要求の両方に付ける。2026-12-10 追記、実装に合わせた）。確定したら、そのユーザーの一時保存を試みによらずすべて消す（負けた端末の確定は、もう版 2 なので 409 `key_hierarchy_changed` になる）。試みを取りやめるとき（`DELETE`）は、その試みの行だけを消す
- **版 2 は第 2 段（ADR 0012 の v2）の上にだけ置く**：CLI（`masterkdf.rs` の `reconcile`）と WebUI は「第 2 段が無ければ世代 0」を前提にしている（ADR 0012 の 3、ADR 0016 の 2-2）。v1 のアカウント（世代 0）で鍵の階層だけを変えて世代を進めると、この前提が崩れる。そこで、v1 のアカウントを版 2 にする切り替えは、同じトランザクションで第 2 段も入れて v2 にする。第 2 段のコストは ADR 0016 の 2-2 の表と同じ（目標があれば目標、無ければ `MASTER_COST_MIN`）。版 2 のアカウントは必ず v2 で、世代は 1 以上になる
- **切り替えの時機**：パスワードでログインしたクライアントが、初回の同期のあとに行う（ADR 0012 の 6-2 の切り替えと同じ時機。どちらも要るときは 1 回の切り替えにまとめる）。保留中のローテーション（ADR 0013）があれば見送る。PRF の解錠を有効にする操作（2-1）は、版 2 のアカウントでだけ出す
- **端末の手元の控え**：CLI はオフラインでも解錠する（ADR 0009 の 2、ADR 0012 の 6-1）。版 2 では、Master Key だけではキャッシュの Vault Key を開けない。そこで CLI は、`kdf_known` の世代ごとに、その世代の Master Key で包んだ `wrapped_account_key` と `account_key_id` を `account.json` に控え、同じ世代のキャッシュと組で保存する。世代を消すときは控えも消す。WebUI と拡張は手元のキャッシュを持たない（ADR 0014 の 5）ので、ログインとロック解除のたびにサーバから取る（5）
- **互換**：版 2 になったアカウントは、Account Key を知らない古いクライアントでは開けない。ADR 0012 の v2 と同じく、すべてのクライアント（CLI・WebUI・拡張）が版 2 を読めるようになってから、切り替えを有効にする（9）
- **書き込みで版を照らす**：配る版をそろえるだけでは、版 2 を知らない古いクライアントが、世代だけを付けて Master Key でラップした Vault Key を送れてしまう（既存の Vault が無いアカウントでの Vault の作成など）。Vault Key のラップを書く API（Vault の作成、`PATCH /vaults/{id}` で `wrapped_key` を変えるとき、ローテーション、ADR 0012 の切り替え、ADR 0016 のパスワードの変更）は、本文に `key_hierarchy` を足し、書き込みのトランザクションで、世代（ADR 0012 の 5-1）と一緒にアカウントの今の版と照らす。版 2 のアカウントで、版を送らない要求や違う版の要求は 409 `key_hierarchy_changed` で断る
- **ADR 0016 の 2（パスワードの変更）**：版 2 のアカウントでは、全 Vault の `wrapped_key` の代わりに `wrapped_account_key` を送る。照合（世代・`auth_epoch`・セッションの失効）はそのまま。版 1 のアカウントは、今の手順のまま
- **版 2 では、Master Key を変える確定でローテーションの照合を外す**（2026-12-10 追記、#163）：版 2 では、保留中のローテーション（ADR 0013）の新しい Vault Key は Account Key でラップして持つので、Master Key が変わっても開ける。そこで、版 2 のアカウントの次の確定では、ADR 0012 の 5-2 の 409 `rotation_pending` と、Vault の集合（`generation`・`version`・`key_epoch`）の照合を行わない。第 2 段の切り替え（ADR 0012 の `POST /account/master-kdf`）、パスワードの変更（ADR 0016 の 2-4）、復旧の完了（ADR 0018 の 5）。どれも Vault のラップを触らず、`users.wrapped_account_key` だけを置き換えるため。パスワードを忘れた利用者は、保留中のローテーションを確定も取りやめもできないので、照合を残すと復旧が進めなくなる
  - 3 つの確定はどれも、本文の `expected_generation`・`key_hierarchy`・`account_key_id`（包み直した Account Key の ID）を、書き込みのトランザクションで今の値と照らす（違えば 409 `master_key_changed`・`key_hierarchy_changed`・`account_key_changed`）。Vault の集合の照合を外したので、全 Vault のラップを置き換える操作（版 2 への切り替え、Account Key の作り直し）との競合は、`account_key_id` の照合で止める。第 2 段の切り替え（ADR 0012 の 3 の `POST /account/master-kdf`）の本文には、版 2 では全 Vault の `wrapped_key` の代わりに `wrapped_account_key` と `account_key_id` を入れる
  - ローテーションの開始と確定の照合（ADR 0012 の 5-2 の `vault_rotations.master_key_generation` と 409 `rotation_stale`）は、版 2 では Master Key の世代ではなく Account Key の ID に結び付ける。開始の本文に、新しい Vault Key のラップに使った Account Key の ID（`account_key_id`）を入れ、書き込みのトランザクションで今の `users.account_key_id` と照らす（違えば 409 `account_key_changed`）。照らした値を `vault_rotations.account_key_id` に残し、確定のときに今の `users.account_key_id` と違えば 409 `rotation_stale` で断る。Master Key の世代が変わっても、保留中のローテーションは続けられる。版 1 のアカウントは、今どおり世代で照らす（版 1 で作った行の `account_key_id` は NULL）
  - Vault の作成と、`PATCH /vaults/{id}` で `wrapped_key` を変えるとき（ADR 0012 の 5-1、上の「書き込みで版を照らす」）も、版 2 では Master Key の世代ではなく、本文の `account_key_id` を今の `users.account_key_id` と照らす。版 2 の Vault Key は Account Key でラップするので、ほかの端末がパスワードを変えて世代が進んでも、Vault の作成は断らない
  - 版 2 への切り替え（`POST /account/key-hierarchy`）と Account Key の作り直し（1-1）は、全 Vault のラップを置き換えるので、今どおり保留中のローテーションがあれば 409 `rotation_pending` で断る

#### 1-1. Account Key の作り直し（版 2 を有効にする前に入れる）

Account Key はパスワードを変えても変わらない。これは PRF と復旧キーのラップを保つための性質だが、守り直しの道を 1 つ減らす。

- 今の版 1 では、古いパスワードと Secret Key と古いバックアップが漏れても、パスワードを変えて各 Vault の鍵をローテーションすれば（ADR 0013）、新しい Vault Key は新しい Master Key でラップされ、漏れたものでは開けない（ADR 0016 の却下した案「パスワードの変更で Vault Key を作り直す」）
- 版 2 では、漏れたバックアップから古い Master Key で Account Key を取り出せ、Account Key はパスワードを変えても同じなので、ローテーションしたあとの Vault Key も開ける。漏れたものが古い KDF のコストのバックアップでも同じ（ADR 0012 の 8）
- 盗まれたパスキーと、削除する前のバックアップの組（7）も同じ

そこで、版 2 への切り替えを有効にする前に、Account Key の作り直しを入れる。作り直しは、新しい Account Key を作り、全 Vault の鍵をローテーションしたうえで（ADR 0013）、新しい Vault Key を新しい Account Key でラップし、Master Key のラップを置き換え、PRF のラップをすべて消す（そのパスキーで始めたセッションも失効させる。2-1 の無効と同じ）。PRF の解錠は、作り直したあとに有効にし直す。#163 の復旧キーのラップも消し、作り直しを求める。中身（一時保存、途中で止まったとき）は ADR 0013 のローテーションに載せる形で、実装の前に別の ADR で決める。パスワードの変更の画面の案内（ADR 0016 の却下した案の、漏れた疑いがあればローテーションする案内）は、版 2 では「Account Key の作り直し」を案内する

ADR 0012 の却下した案は、Account Key を「チームの共有を設計するときに決め直す」とした。#163 と #168 の 2 つが同じ中間の鍵を求めるので、ここで決め直す。チームの共有（X25519 の鍵の組）も、Account Key に鍵の組を結び付ける形で載せられる。

### 2. PRF の解錠を有効にする（パスキーごと）

#### 2-1. 有効にする手順

- 登録（ADR 0015 の 6）の `create()` には、いつも `prf: { eval: { first: <3 の入力> } }` を付ける。Windows Hello は、登録のときに `eval` を渡さないと PRF に対応していると返さない（背景の表）。結果の `prf.enabled` と、値が返れば `prf.results` を、登録の画面で使う
- WebUI のパスキーの一覧に、パスキーごとに［このパスキーでロック解除］の切り替えを出す（登録の画面では、`prf.enabled` が真なら既定で入れておく）。登録とは別の操作として持つのは、登録の `create()` で PRF の値が返るかが認証器とブラウザで違い、返らないときにもう一度 `get()` を呼ぶことになるため
- 有効にするには、ログインして Account Key を開いた状態（パスワードでも PRF でもよい）で、`allowCredentials` を空にした `get()` を、PRF の入力（3）を付けて呼ぶ。利用者が選んだクレデンシャルの ID が、有効にしようとしたものと同じかを確かめる。違えば「選んだパスキーが違います」と出してやり直させる。この `get()` を step-up（ADR 0015 の 4）にも使う
- **サーバでも対象のパスキーを確かめる**：この `get()` の challenge は、`POST /account/passkeys/{id}/prf/options`（普通のセッション。step-up は求めない。このアサーションが step-up になるため）でサーバが作り、`webauthn_challenges` に `purpose = prf_enable`、セッション、対象のクレデンシャル ID と一緒に置く。`PUT /account/passkeys/{id}/prf` は、本文のアサーションを検証し、署名したクレデンシャルが route の `{id}` と同じで、challenge がこのセッションと `{id}` のものであることを確かめ、このアサーションで step-up を満たしたものとする（`second_factor_at` を入れる）。同じトランザクションで、本文の `account_key_id` が今の `users.account_key_id` と同じかを確かめ（違えば 409 `account_key_changed`。別の端末が Account Key を作り直したあとに、古い Account Key のラップを書かせないため。クライアントは同期し直してやり直す）、challenge を消してラップを書く。ほかのパスキーで step-up しただけのセッションで、対象のパスキーを確かめずにラップを書き換えさせないため
- `allowCredentials` を空にするのは、4 のログインと同じ呼び方で値が返ることを確かめるため。ADR 0015 の段階で登録したパスキーには、discoverable でないもの（`residentKey` を求めずに作ったセキュリティキーのクレデンシャルなど）がありうる。クレデンシャルを指定した `get()` では PRF の値が取れても、指定しないログインでは認証器がそのパスキーを出せない。空の `get()` でそのクレデンシャルが選べなければ、「このパスキーはロック解除に使えません。登録し直すと使えることがあります」と出し、有効にしない
- 返った PRF の値から PRF Wrap Key を作り（3）、Account Key をラップして `PUT /account/passkeys/{id}/prf`（普通のセッション。本文 `{ "challenge_id", "assertion", "prf_wrapped_account_key", "account_key_id" }`。`challenge_id` は `options` が返した値、`assertion` は 6 のとおり PRF の値を除いて組み立てたもの）で送る。サーバは `webauthn_credentials` の行に置く
- 送る前に、作ったラップを同じ PRF Wrap Key で開き、Account Key と一致することを確かめる（ADR 0012 の 4 の手順 4 と同じ考え方）
- `get()` の結果に PRF の値が無ければ（`prf.results` が無い）、「このパスキーはロック解除に対応していません。マスターパスワードでのログインは今までどおり使えます」と出し、有効にしない
- 無効にするのは `DELETE /account/passkeys/{id}/prf`（step-up）。行の PRF のラップを消し、同じトランザクションで、そのクレデンシャルで始めたセッション（6 のパスキーの削除と同じ範囲）を失効させ、WAL の切り詰め待ちを記録する（`db::mark_wal_pending`）。コミットのあとに WAL のチェックポイントを行う（ADR 0012 の 8。古いラップを WAL に残さない）

#### 2-2. どの認証器に出すか

- 有効にできるかは、実際に `get()` を呼んで PRF の値が返ったかで決める。ブラウザや OS の版、認証器の種類から推し量って、切り替えを隠したり出したりしない（背景の表のとおり、同じ種類の認証器でも版で変わる）
- PRF の値はクレデンシャルごとに決まる。同期するパスキー（Google パスワード マネージャー、iCloud キーチェーン）は、同期した先の端末でも同じ値を返す。セキュリティキーと、同期しない Windows Hello のパスキーは、その認証器でだけ値を作れる

### 3. PRF の入力と、PRF Wrap Key の作り方

```text
PRF の入力（salt） = SHA-256("serk/v1/prf-unlock")         … サービス全体で 1 つの定数
prf_out           = 認証器が返す 32 バイト
PRF Wrap Key      = HKDF-SHA256(IKM = prf_out, salt = Secret Key, info = "serk/v1/prf-wrap-key" ‖ クレデンシャル ID)
```

- **入力を定数にする理由**：解錠のログイン（4）は、メールアドレスを聞かずに認証器にクレデンシャルを選ばせる（discoverable credential）。どのクレデンシャルが選ばれるかが分からないので、クレデンシャルごとの入力（`evalByCredential`）は使えない。PRF の値は RP ID とクレデンシャルごとに違うので、入力が定数でも、クレデンシャルの間で値が同じになることは無い。WebAuthn の仕様も、ブラウザが入力に `"WebAuthn PRF"` の前置きを付けてハッシュするので、ほかの用途の `hmac-secret` の値とは混ざらない
- **Secret Key を混ぜる**（採る）：PRF Wrap Key の HKDF の salt に Secret Key を入れる。Secret Key は ADR 0003 の 2 のとおり、端末にあってサーバには無い値で、次を守る
  - 同期するパスキーが、パスキーの同期先のアカウント（Google、Apple）ごと盗まれても、Secret Key が無ければデータは開けない（ログインのセッションは作れる。7）
  - サーバの DB が漏れたときの守りは、PRF の値（256 ビット）だけで足りる。Secret Key は、この点では守りを足さない
  - 代わりに、PIN だけで開くには、その端末に Secret Key が保存されている必要がある。WebUI では #167（Secret Key をこの端末に覚えさせる）が要る。#167 は入れると決めた。保存していない端末では、PRF の解錠でも Secret Key を聞く（マスターパスワードは聞かない）
- Secret Key を混ぜない案は、7 と却下した案に書く

### 4. PRF の解錠でログインする

```text
クライアント（WebUI）                         サーバ
  │ POST /auth/passkey-unlock/options              │ challenge を作る（allowCredentials は空）
  │◀───────────────────────────────────────────────│
  │ navigator.credentials.get({ challenge, userVerification: "required",
  │   extensions: { prf: { eval: { first: 定数 } } } })
  │ POST /auth/passkey-unlock（アサーション）        │ userHandle でアカウントとクレデンシャルを引き、
  │───────────────────────────────────────────────▶│ 署名・UV・回数を確かめる
  │                                               │ PRF のラップが無い → 403 prf_not_enabled
  │◀───────────────────────────────────────────────│ ある → 200 トークン、prf_wrapped_account_key、
  │                                               │   key_hierarchy・世代、kdf の情報（ADR 0012）
  │ prf_out（+ Secret Key）で Account Key を開き、Vault Key を開く
```

- 応答の `prf_wrapped_account_key` は、そのクレデンシャルの PRF のラップ（6 の `webauthn_credentials.prf_wrapped_account_key`）で、PRF Wrap Key で開く。Master Key で包んだ `wrapped_account_key`（1）とは別のもので、パスワードでのロック解除と緊急キットの印刷（5）にだけ使う。パスキーでのロック解除（5）は、ログインで受け取った `prf_wrapped_account_key` を使う

- **どの Secret Key を使うか**：メールアドレスを聞かないので、クライアントは応答の `account_id`（ADR 0016 の 3-3 の `users.public_id`）で、その端末に保存した Secret Key（#167）を引く。保存していなければ Secret Key を入力させる（マスターパスワードは聞かない）

- **発行のときにクレデンシャルを照らし直す**：アサーションの検証からセッションの発行までのあいだに、別の端末でそのパスキーを削除したり PRF を無効にしたりすると、削除のトランザクションはまだ無いセッションを失効できない。そこで、セッションを作る書き込みのトランザクションの中で、クレデンシャルの行がまだあり、PRF のラップが検証のときに読んだもの（`prf_account_key_id` と `prf_enabled_at`）のままかを確かめ、違えば 401 にする（ADR 0016 の 2-3 の `auth_epoch` と同じ考え方）
- **challenge の発行を絞る**：`POST /auth/passkey-unlock/options` は認証なしで呼べ、呼ぶたびに challenge の行を作る。DB に書く前に、送信元ごとの回数（ADR 0016 の 1-2 の送信元ごとの制限と同じ仕組み）と、サーバ全体の未使用の challenge の数の上限で絞り、超えたら 429 を返す
- **challenge は 1 回だけ使う**：`options` で作った challenge は、ADR 0015 の 6 の `webauthn_challenges` に `purpose = passkey_unlock` で置き、5 分で切れるようにする。`POST /auth/passkey-unlock` は、トークンを出す書き込みと同じトランザクションで challenge の行を消し、消せなかった（無い・切れた・使った）ら断る。このログインでは、アサーションの検証だけがセッションを出す条件で、署名の回数は同期するパスキーでは常に 0 なので、同じアサーションの再送を回数では見分けられない
- **ログインの種類を足す**：PRF のラップを置いたクレデンシャルでのアサーション（user verification は `required`）は、それだけでセッションを始められる。Auth Key のログイン（ADR 0007）は経ない。ADR 0015 の却下した案「パスキーだけでのログイン」は、鍵の導出にどのみちパスワードが要るので手間が減らない、という理由だった。PRF で鍵を取り出せるので、その理由は当たらなくなる
- **PRF のラップが無いクレデンシャルでは、セッションを始めない**（403 `prf_not_enabled`）。PRF に対応しない認証器や、有効にしていないパスキーが、パスワードの要らないログインの入口になると、データを開けないのにセッションだけ取れる道が増える。クライアントは「このパスキーではロック解除できません。マスターパスワードでログインしてください」と出し、今のログインの画面に戻す
- **メールアドレスを聞かない**：`allowCredentials` を空にし、認証器にクレデンシャルを選ばせる。メールアドレスを先に聞いて `allowCredentials` を返す形にすると、メールアドレスごとの応答の違いから、登録済みかとパスキーの有無が分かる（ADR 0012 の合格ライン 3 と同じ問題）。ADR 0015 の登録は `residentKey` を `preferred` にする（Windows Hello と同期するパスキーは、もともと discoverable）。`required` にはしない。discoverable なクレデンシャルを作れないセキュリティキーや、保存の枠が埋まったキーを、2 つ目の要素として登録できなくなるため。discoverable であることは、PRF の解錠を有効にする条件（2-1）でだけ求める。webauthn-rs の discoverable の認証の API を使う。0.6 での API の形は実装の PR で確かめる
- **セッション**：作るセッションは普通のセッション（ADR 0007）で、`second_factor_at` を入れる（パスキーの確かめを通ったため。ADR 0015 の 4）。`login_method = passkey_prf` と、使ったクレデンシャル（`login_credential_id`）をセッションに記録し、セッションの一覧に出す。`login_credential_id` は、PRF のログインだけでなく、パスキーで確かめて作ったすべてのセッション（ADR 0015 の WebUI のその場の確かめ、CLI と拡張の承認の画面）に記録する。復旧コードで作ったセッションは NULL にする。このセッションから発行した拡張用のセッション（ADR 0014 の 2）にも、同じクレデンシャルを写す
- **認証の設定を変える操作には Auth Key も求める**：パスキーの追加・削除・PRF の有効と無効（2-1）・復旧コードの作り直し（ADR 0015 の 4 と 6 の step-up の操作）は、`login_method = passkey_prf` のセッションでは、step-up に加えて `current_auth_key` の照らし直し（ADR 0016 の 2-5 と同じ。`auth_epoch` も照らす）を求める。同期するパスキーだけが漏れた人が、パスキーだけで始めたセッションから、本来の利用者のパスキーを消したり復旧コードを作り直したりして、マスターパスワードと Secret Key を持つ本人を締め出すのを防ぐため
- **Master Key のラップを置き換える操作にも Auth Key を求める**：第 2 段の切り替え（ADR 0012 の `POST /account/master-kdf`）と鍵の階層の切り替え（`POST /account/key-hierarchy`）は、ADR 0012 では普通のセッションで呼べる。`login_method = passkey_prf` のセッションから呼べると、開けないラップで `users.wrapped_account_key` を置き換え、パスキーを無くしたあとにマスターパスワードで開く道を壊せる。そこで、このセッションでは、どちらの API も `current_auth_key` の照らし直しを求める（WebUI は、PRF でログインしたセッションではそもそも切り替えを行わない。4 の「鍵の世代の追従」）
- **拡張用のセッションの発行**：このセッションから拡張用のセッションを発行するときも、ADR 0016 の 2-3 のとおり、挿入と同じトランザクションの中で元のセッションが失効していないことを確かめる。パスキーの削除・PRF の無効と発行が重なっても、失効のあとに拡張用のセッションが作られないようにするため
- **総当たりの制限**：アサーションの失敗は、クレデンシャル ID ごとと、サーバ全体で数える（ADR 0015 の 4 の `lookup` と同じ形）。アカウントの 2 つ目の要素のロック（ADR 0015 の 4）のあいだは、PRF のログインも断る
- **PRF の値が返らなかったら、アサーションを送らない**：PRF を有効にしたパスキーでも、別の OS やブラウザでは、アサーションは返るのに PRF の値が返らないことがある（背景の表）。WebUI は、`get()` の結果に `prf.results.first` があることを確かめてから `POST /auth/passkey-unlock` を送る（値そのものは送らない。6）。無ければ送らずに「この端末のブラウザでは、このパスキーでロック解除できません。マスターパスワードでログインしてください」と出す。データを開けない環境にセッションを出さないため
- **PRF のラップが開けなかったとき**：同じクレデンシャルでも PRF の値が変わることがある（背景の表の iPhone のハイブリッド）。Account Key を開けなければ、取ったセッションをログアウトして捨て、「このパスキーではロック解除できませんでした。マスターパスワードでログインし、パスキーのロック解除を設定し直してください」と出す。サーバに失敗を知らせる API は置かない（サーバには、開けたかどうかが分からない）
- **鍵の世代の追従**：応答の `key_hierarchy`・`master_key_generation` は、ADR 0012 の差分同期の世代の照合に使う。PRF のログインでは第 1 段の結果が無いので、第 2 段の切り替え（ADR 0012 の 6-2）は行わない。版 1 のアカウントには PRF のラップが無いので、このログインは起きない
- **Auth Key が要る操作**：パスワードの変更・メールアドレスの変更・削除・最初のパスキーの登録（ADR 0015 の 6、ADR 0016 の 2-5）は、今どおり `current_auth_key` を求める。PRF でログインしたセッションでも、これらの操作ではマスターパスワードを聞く

### 5. WebUI のロックと解除

- WebUI のロック解除（`VaultSession.unlock`）は、今はログインのときの Auth Key のダイジェスト（`authDigest`）と照らす。PRF でログインしたセッションでは、ロック解除の画面に［パスキーでロック解除］を出し、ログインに使ったクレデンシャルを `allowCredentials` に入れた `get()` を PRF の入力付きで呼ぶ。challenge は手元で作った乱数でよい（サーバに送らない。PRF の値は challenge によらない）。PRF Wrap Key で、手元に持っている `wrapped_account_key` を開けたら解除とする。開けなければ断る
- マスターパスワードでのロック解除も残す（パスキーを使えなくなったときのため）。PRF でログインしたセッションでは `authDigest` が無いので、入力したパスワードと Secret Key で第 1 段・第 2 段を導出し、Master Key で包んだ Account Key を開けたら解除とする。そのために、`GET /account/master-kdf`（ADR 0012 の 3。第 2 段のパラメータと世代を返す）の応答に、`key_hierarchy` と、今の世代の Master Key で包んだ `wrapped_account_key`・`account_key_id` を足す。第 1 段のパラメータは今どおり `kdf-params` で取る。WebUI は、PRF のログインの直後にこの 2 つを取ってメモリに持ち、ロックのあいだも捨てない（どちらも暗号文とパラメータで、秘密ではない）。ロック解除のときに世代が変わっていれば、取り直す
- Account Key と PRF Wrap Key は Web Worker の WASM の鍵束にだけ持ち、ロックでゼロ化する（今の Master Key と同じ）
- **アカウントの鍵の再生成を始めるとき**（ADR 0019 の 2）：PRF でログインしたセッションでも、入力したマスターパスワードと Secret Key から今の世代の第 2 段のパラメータで導出した Master Key で、今の `wrapped_account_key` を開け、鍵束の Account Key と同じだったときは、そのセッションは Master Key を持ち、以後はパスワードでログインしたセッションと同じに扱う（ロック解除の照合、第 2 段と鍵の階層の切り替え、作り直しの書き込み）。開けなければ何も変えずに断る
- **緊急キットの印刷**（ADR 0016 の 4-1）：今は、入力したマスターパスワードと Secret Key から作った Auth Key を `authDigest` と照らしてから印刷する。PRF でログインしたセッションには `authDigest` が無いので、上のパスワードでのロック解除と同じく、入力から導出した Master Key で今の `wrapped_account_key` を開けたら印刷する
- **ブラウザ側の PRF の値**：PRF の値は、`get()`・`create()` を呼んだメインスレッドの `ArrayBuffer`（`getClientExtensionResults().prf.results.first`）に先に置かれる。この値は、1 つの関数で受け取り、`postMessage` の transfer で Worker に移す（コピーを作らない。transfer のあと、メインスレッドのバッファは長さ 0 になる）。Worker は WASM に写したら、受け取ったバッファを `fill(0)` で消す。WASM の中のコピーは PRF Wrap Key を作ったらゼロ化する。成功・失敗（ラップが開けない、選んだパスキーが違う）のどの道でも、`finally` で消す。WASM に写した値と、そこから作った鍵は、Rust の側で `zeroize` を当てた型に持つ（AGENTS.md の鍵のゼロ化）。Worker を止めるのは、ゼロ化を終えたと Worker から知らせを受けてからにする。transfer した直後に Worker が異常終了したとき（タブを閉じた、ブラウザがプロセスを落とした）は、Worker の `finally` は走らず、メインスレッドから消す手段も無いので、ゼロ化は約束できない（ブラウザがプロセスのメモリを返すのに任せる）。transfer できなかったとき（Worker が無い）は、メインスレッドで `fill(0)` してから捨てる。ブラウザの内部に残るコピーは消せない（マスターパスワードの入力欄の文字列と同じ扱い）

### 6. サーバに置くものと API

`webauthn_credentials` に列を足す（新しい migration。#154 の `0008_passkeys.sql`、ADR 0016 の `0009` 以降のあと）。

| カラム | 中身 |
|---|---|
| `webauthn_credentials.prf_wrapped_account_key` | PRF Wrap Key で Account Key を包んだエンベロープ。NULL なら PRF の解錠は無効 |
| `webauthn_credentials.prf_account_key_id` | 包んだ Account Key の ID（Account Key を作り直したとき、古いラップを見分けるため） |
| `webauthn_credentials.prf_enabled_at` | 有効にした時刻 |
| `webauthn_credentials.prf_wrap_format` | ラップの形式の番号（1 の v2 なら 2）。NULL は、番号を送らないクライアントが作った v1（2026-12-22 追記。migration `0023_account_key_wrap_format.sql`） |
| `users.key_hierarchy` | 1 の鍵の階層の版 |
| `users.wrapped_account_key`、`users.account_key_id` | Master Key で包んだ Account Key と、その ID |
| `sessions.login_method` | `auth_key` / `passkey_prf` |

| メソッドと route | 認証 | すること |
|---|---|---|
| `POST /auth/passkey-unlock/options`、`POST /auth/passkey-unlock` | なし（アサーション） | 4 |
| `POST /account/passkeys/{id}/prf/options` | 普通のセッション | 2-1 |
| `PUT /account/passkeys/{id}/prf` | 普通のセッション（本文のアサーションで step-up を満たす） | 2-1 |
| `DELETE /account/passkeys/{id}/prf` | step-up | 2-1 |
| `POST /account/key-hierarchy`、`POST`/`DELETE /account/key-hierarchy/staged-vaults` | 普通のセッション（PRF のセッションでは Auth Key も） | 1 の版 2 への切り替え（ADR 0012 の `master-kdf` と共通の関数で）。サーバの設定 `SERK_KEY_HIERARCHY_V2`（既定は無効）が有効になるまで、確定を 409 `key_hierarchy_disabled` で断る。管理者は、そのサーバを使うすべてのクライアントを版 2 を読める版に上げてから有効にする（ADR 0012 の 7 の目標の設定と同じ考え方）。クライアントの側で切り替えを止めるだけでは、先に上げた端末が確定し、古い CLI や拡張で開けなくなるため |

- **ラップの形式の番号**（2026-12-22 追記、#330）：`PUT /account/passkeys/{id}/prf` の本文に `wrap_format` を足す。省略でき、受け付ける値は 2 だけ（ほかは 400 `invalid_wrap_format`）。DB の CHECK では絞らない（次の形式を足すときに、テーブルを作り直さないため）。省略した要求でラップを置き換えたら NULL に戻し、ラップを消したら番号も消す。`GET /account/passkeys` が `prf_wrap_format` を返し、WebUI は、有効なのに番号が無いパスキーと、v1 で開けたパスキーに設定し直しを案内する。番号はクライアントの申告なので、案内にだけ使う。サーバが嘘をついて起きるのは、案内が出ない・余計に出る、まで。v1 を読む処理を消してよいかも、番号の件数だけでは決めない
- **PRF の値を送らない**：ブラウザは PRF の値を、アサーションと登録の結果（`getClientExtensionResults().prf.results`）に入れて返す。`PublicKeyCredential.toJSON()` などで結果を丸ごと文字列にすると、PRF の値がサーバへの本文に入る。WebUI は、登録・step-up・ログイン・有効にする操作のどれでも、サーバの検証に要るフィールド（`id`、`rawId`、`type`、`response` の各値、PRF 以外の拡張の結果）だけを手で組み立てて送り、`prf` の結果は本文に入れない。共通の関数を 1 つにし、本文に `prf` の鍵が無いことを単体テストで確かめる。サーバも、受け取った `clientExtensionResults` に `prf.results` があれば、ログに残さず 400 で断る（クライアントの誤りを早く見つけるため）
- **ゼロ知識の境界**：サーバが受け取るのは、PRF Wrap Key で包んだ Account Key（AEAD の暗号文）と、Master Key で包んだ Account Key だけで、`prf_out`・PRF Wrap Key・Account Key・Secret Key は受け取らない。`prf_out` は 256 ビットの値で、サーバの DB が漏れても、PRF のラップからは総当たりで開けない
- **承認したあとのポーリングでも照らし直す**：ADR 0015 の CLI と拡張のログイン（3-2）は、パスキーでの承認とポーリングでの発行が別の要求で、そのあいだにパスキーを削除すると、削除はまだ無いセッションを失効できない。保留中のログイン（`pending_logins`）に承認に使ったクレデンシャル ID を記録し、ポーリングでトークンを出す書き込みのトランザクションの中で、そのクレデンシャルの行がまだあることを確かめる。無ければ保留中のログインを消して 410 にする。作ったセッションの `login_credential_id` にも、その ID を入れる
- **パスキーの削除**（ADR 0015 の 6 の `DELETE /account/passkeys/{id}`）：行と一緒に PRF のラップも消える。同じトランザクションで、そのクレデンシャルで始めたセッション（`login_credential_id` が一致するもの。拡張用のセッションとリフレッシュトークンを含む）を失効させる。盗まれたと気づく前にそのパスキーでログインされていても、削除のあとに使い続けさせないため（ADR 0015 の 4 のとおり、リフレッシュではパスキーを求めない）。`secure_delete` と WAL のチェックポイント（ADR 0012 の 8）を、パスワードの変更と同じく削除のあとにも行う
- **マスターパスワードの変更**（ADR 0016 の 2）：版 2 のアカウントでは Account Key は変わらないので、PRF のラップは作り直さない。パスワードの変更の画面に「パスキーでのロック解除は、パスワードを変えても使えます。パスキーを無くした・盗まれた疑いがあれば、パスキーを削除してください」と出す
- **メールアドレスの変更**（ADR 0016 の 3）：鍵に関わらないので、PRF のラップも変わらない
- **アカウントの削除**（ADR 0016 の 5）：`webauthn_credentials` は `ON DELETE CASCADE` なので、PRF のラップも消える
- **パスキーを全部消したとき**（ADR 0015 の 5）：PRF のラップも全部消える。マスターパスワードでのログインだけになる
- **実装に合わせた追記**（2026-12-10、段取り 6 のサーバ）：
  - migration は `0014_passkey_prf.sql`。`sessions.login_method` の値は `auth_key` と `passkey_prf` で、Auth Key のログインにパスキーを足したセッション（ADR 0015 の WebUI のその場の確かめ、承認の画面）は `auth_key` のまま `login_credential_id` だけを入れる。`login_credential_id` は外部キーにしない（パスキーの行を消す前に、同じトランザクションでセッションを失効させるため）。保留中のログインには、承認に使ったパスキーを `pending_logins.approved_credential_id` に記録する
  - 解錠のログインの challenge は、アカウントにもセッションにも結び付かないので、`webauthn_challenges` ではなく `passkey_unlock_challenges` に置く。有効にする操作の challenge は `webauthn_challenges` に `purpose = prf_enable` で置く（用途の `CHECK` を広げるため、テーブルを作り直した）
  - 有効にする操作と解錠のログインの options は、webauthn-rs の discoverable の認証（`conditional-ui` の feature）で作り、`allowCredentials` を空で、`mediation` を付けずに返す。登録の options の `residentKey` は `preferred` にする
  - 有効にする操作で、選んだクレデンシャルが `{id}` と違えば 400 `wrong_passkey`、challenge が別のパスキーのものなら 400 `invalid_challenge`。解錠のログインの失敗（challenge が無い・使った、`userHandle` でパスキーを引けない、署名が合わない、確かめたあとにパスキーや PRF のラップが変わった）は、どれも 401 にする
  - 解錠のログインの制限の設定：challenge の発行は送り元ごとに 1 分 30 回（`passkey_unlock_options_per_source`）、未使用の challenge はサーバ全体で 10,000 件（`passkey_unlock_max_challenges`）。失敗はクレデンシャルごとに 1 分 10 回、サーバ全体で 1 分 1,000 回。どれも `rate_limits` で数える。アカウントの 2 つ目の要素のロック（ADR 0015 の 4）のあいだは断るが、解錠のログインの失敗はアカウントの失敗としては数えない（数えると、パスキーの ID と `userHandle` を知る人が、確かめられないアサーションを送るだけで、Auth Key のログインと復旧コードのログインまで止められる）。challenge の取り出しと、ロックの確かめ・枠の確保は 1 つのトランザクションで行い、取り出せた 1 つの要求だけを確かめに進める
  - パスキーだけで始めたセッションに求める Auth Key は、本文の `current_auth_key`（登録の options は今どおり `auth_key`）で受け取る。無ければ 403 `reauthentication_required`、合わなければ 403 `reauthentication_failed`。本文の無い `DELETE`（パスキーの削除、PRF の無効）と `POST /account/recovery-codes` は、本文を省ける形のまま、パスキーだけで始めたセッションでだけ本文を求める
  - サーバの設定 `SERK_PASSKEY_UNLOCK`（既定は無効）を足す。無効のあいだは、PRF の有効化を 409 `passkey_unlock_disabled`、解錠のログインを 503 `passkey_unlock_disabled` で断る。同じ DB を使うすべてのサーバのプロセスをこの版に上げてから有効にする。古い版のサーバは `sessions.login_method` を見ないので、パスキーだけで始めたセッションが古い版のサーバに来ると、Auth Key を求められない（ADR 0015 の、更新の途中に古い版のサーバが残る前提と同じ）。`SERK_KEY_HIERARCHY_V2` も要る
  - この migration より前にパスキーで確かめて始めたセッションには、`login_credential_id` が無い。そのパスキーを消しても、そのセッションは失効しない。更新のときに、パスキーのあるアカウントのセッションをすべて失効させる案は採らない（利用者が全員ログインし直しになるため。#168 で決めた）
  - パスキーの削除と PRF の無効で失効させるセッションから、その操作をしたセッションは除く。そのセッションは、操作のために step-up（パスキーだけで始めたセッションなら Auth Key も）を通っていて、除かないと、ログインに使ったパスキーを消した利用者がその場でログアウトされる
  - サーバは、受け取ったクレデンシャルの `clientExtensionResults`（と `extensions`）に `prf.results` があれば、型に読む前に 400 `invalid_json` で断る（登録・step-up・ログイン・承認・有効にする操作・解錠のログインのすべて）

### 7. 守るものと、守らないもの

守るもの：

- サーバの DB とバックアップが漏れても、PRF のラップは、パスキー（認証器の秘密）が無ければ開けない
- パスキーを無くしても、マスターパスワードと Secret Key で Account Key を開ける（Master Key のラップは今どおり残る）。ログインには、ADR 0015 のとおり、残りのパスキーか未使用の復旧コードが要る
- Secret Key を混ぜる案（3）なら、同期するパスキーの同期先のアカウントを乗っ取られても、Secret Key が無ければデータは開けない

守らないもの、変わるもの：

- **ログインの要素が減る**：PRF のラップを置いたパスキーは、それだけでセッションを始められる。Auth Key（マスターパスワードと Secret Key）とパスキーの 2 つを求める ADR 0015 の形より、ログインに要るものは少ない。パスキーの user verification（PIN・生体認証）を `required` にし、端末を持つことと PIN を知ることの 2 つを求める形として受け入れる。セッションでできること（Vault の削除など。ADR 0015 の背景）は、パスキーを盗まれたときにできるようになる
- **端末と PIN を取られたとき**：Windows Hello の PIN を知られ、端末を使われると、データを開かれる。マスターパスワードで守っていたときより弱い。Windows Hello の PIN の試行の制限（TPM のロックアウト）に頼る
- **削除したパスキーと、削除する前のバックアップ**：パスキーを削除しても、削除する前のバックアップには PRF のラップが残る。盗まれた認証器とそのバックアップがそろうと、Account Key を取り出せる。Account Key は変えないので、取り出された Account Key は、そのあとのデータも開ける。盗まれた疑いがあれば、パスキーを削除し、Account Key を作り直す（1-1）。各 Vault の鍵のローテーション（ADR 0013）だけでは足りないことを、運用の文書に書く。古いパスワードと Secret Key と古いバックアップが漏れた疑いのときも同じ（1-1）
- **WebUI を配るサーバを乗っ取られたとき**：書き換えた WebUI の JavaScript が `get()` を呼べば PRF の値を取れる。マスターパスワードを打たせて盗むのと同じで、ADR 0003 の WebUI の前提（サーバが配る JavaScript を信じる）は変わらない

### 8. CLI と Chrome 拡張では使わない

- **CLI**：CLI はブラウザを持たず、自分では WebAuthn を呼べない。ADR 0015 の 3-2 のように WebUI の承認の画面に回す形にすると、WebUI が開いた Account Key（か PRF の値）を、サーバを通して CLI に渡すことになる。CLI の一時的な公開鍵で封じればサーバには読まれないが、デバイス認可の形では、攻撃者が自分の CLI で始めた要求を利用者に承認させると、攻撃者に Account Key が渡る（ADR 0015 の 7 のフィッシングは、攻撃者が先に Auth Key を持っている必要があったが、こちらは何も要らない）。CLI は、Windows では常駐エージェントの Windows Hello で Vault Key を開く形（ADR 0004）が既にあり、PIN だけで使うという目的はそちらで満たせる。CLI では PRF の解錠を使わない
- **Chrome 拡張**：Chrome 122 から、`https://<RP ID>` へのホスト権限を持つ拡張のページは、その RP ID でパスキーを呼べる（背景の表。ADR 0015 の 3-2 の C は、確かめていない案だった）。ただし、拡張がそのホスト権限を持つには、利用者が拡張に WebUI のサーバのホストを許す必要があり、拡張の ID はストアと開発用の入れ方で変わる。PRF も通るかは試していない。拡張は、Windows では常駐エージェントにつなぐ形（ADR 0014 の 6）で Windows Hello を使え、つながない形では Secret Key を保存してマスターパスワードだけを聞く（ADR 0014 の 5）。拡張での PRF の解錠は「今後」に置き、拡張のページから PRF の値が取れることを e2e で確かめてから、別の Issue で決める（2026-12-23 追記、#233：仮想認証器では、WebUI と同じ値が取れた。[ADR 0023](0023-extension-passkey-prf-unlock.md) に、Account Key を拡張に入れず、選んだ Vault の鍵だけを拡張の手元で包む形を提案した。実物の認証器で確かめるまで決定にしない）

### 9. 実装の段取り

#154 のサーバと WebUI の PR のあとに置く。ADR 0016 のサーバの PR（パスワードの変更）とは `api/account.rs` が重なるので、その PR のあとにする。

| 順 | PR | 触るもの | 前に要るもの |
|---|---|---|---|
| 1 | **ADR 0017**（この文書） | `docs/adr` | — |
| 2 | **serk-core・serk-wasm：Account Key** | ラップと AAD の `record_kind`（`account_key`・`account_key_prf`）、PRF Wrap Key の導出、golden vector（ネイティブと WASM） | 1 |
| 3 | **サーバ：鍵の階層の版 2** | migration（`users.key_hierarchy`・`wrapped_account_key`・`account_key_id`、一時保存の `purpose`）、`POST /account/key-hierarchy`、Vault の作成・ローテーション・パスワードの変更・第 2 段の切り替えの版 2 の扱い | 2、ADR 0016 のサーバの PR |
| 3a | **Account Key の作り直し**（1-1。先に ADR を書く） | ADR 0013 のローテーションに載せる。サーバ・クライアント | 3 |
| 4 | **CLI・WebUI・拡張：版 2 を読む** | Account Key を開いてから Vault Key を開く。切り替えはまだ有効にしない | 3 |
| 5 | **CLI・WebUI：版 2 への切り替えを有効にする** | ログインのあとの切り替え（ADR 0012 の 6 と同じ時機） | 3a と、4 がすべてのクライアントに入った版 |
| 6 | **サーバ：PRF** | migration（`webauthn_credentials` の PRF の列、`sessions.login_method`・`login_credential_id`）、`passkey-unlock`、`passkeys/{id}/prf`、登録の `residentKey` を `preferred` に、制限 | 3、#154 のサーバの PR |
| 7 | **WebUI：PRF** | パスキーの一覧の切り替え、ログインの画面の［パスキーでログイン］、ロック解除、送る本文から PRF の値を除く共通の関数、e2e（Chrome DevTools Protocol の仮想の認証器。PRF に対応するかは実装の PR で確かめる）。e2e には、パスキーをすべて無くした場合として、サーバの登録は残したまま仮想の認証器からクレデンシャルを消し、マスターパスワード・Secret Key・未使用の復旧コードでログインして全 Vault を開けることを入れる（サーバから最後のパスキーを消すと復旧コードも消えるので、消す操作では無くした場合を確かめられない） | 5・6、#154 の WebUI の PR。PIN だけで開くには #167 |

- 復旧キー（#163）は、3 のあとに別の ADR と PR で足せる（Account Key に復旧キーのラップを 1 つ足す）
- 4 と 5 を分けるのは、版 2 に切り替わったアカウントを、版 2 を読めない古いクライアントで開けなくなるのを避けるため（ADR 0012 の 7、ADR 0016 の 2-2 と同じ）

## 却下した案

- **PRF の値で Master Key を直接包む**：Master Key はパスワードの変更と第 2 段の切り替え（ログインのときに自動で起きる）のたびに変わる。そのたびに、登録したすべてのパスキーで PRF の値を取り直さないと包み直せない。復旧キーで Master Key を包む案（ADR 0016 の 4 の C）と同じ理由で採れない
- **Master Key を、パスキーごとの公開鍵（PRF の値から作る X25519 の鍵の組）に封じる**：パスワードを変えたクライアントが、パスキーなしで新しい Master Key を各パスキーの公開鍵に封じ直せる（Bitwarden の PRF の形に近い）。Account Key を足さずに済むが、パスワードの変更と第 2 段の切り替えの API に、パスキーの数だけ封じ直しを足すことになり、#163 の復旧キーでも同じことをもう一度作ることになる。Account Key なら、どちらもラップを 1 つ足すだけで済む
- **PRF Wrap Key に Secret Key を混ぜない**：Secret Key を保存していない端末でも PIN だけで開ける（#167 が要らない）。しかし、同期するパスキーでは、同期先のアカウント（Google、Apple）を乗っ取った人が、パスキーだけでログインしてデータまで開ける。ADR 0003 の二要素の鍵導出（サーバの外にある Secret Key で守る）の考え方から外れる
- **メールアドレスを先に聞き、`allowCredentials` を返す**：Secret Key を混ぜない形ならクレデンシャルごとの PRF の入力を使える。しかし、メールアドレスごとの応答から、登録済みかとパスキーの有無が分かる。存在しないアカウントにダミーのクレデンシャル ID を返す手もあるが、時間を追って問い合わせると、パスキーを足した・消したことが分かる（ADR 0012 の合格ライン 3 と同じ問題）
- **PRF に対応しないパスキーでも、パスキーだけでログインできるようにする**：ログインしてもデータを開けず、パスワードを聞くことになる。セッションだけ取れる入口が増え、手間は減らない
- **PRF で開いた利用者が、今のパスワードなしでマスターパスワードを変えられるようにする（パスワードを忘れたときの道にする）**：パスキーを持つ利用者は Account Key を開けるので、技術的には新しいパスワードで Account Key を包み直せる。しかし、パスキー（特に同期するパスキー）を盗んだ人が、パスワードを変えて本来の利用者を締め出せる。パスワードを忘れたときの道は #163 の復旧キーで決める
- **CLI で、WebUI の承認の画面を通して Account Key を受け取る**：8 のとおり、承認させる攻撃で Account Key が渡る

## 今後

- 復旧キー（#163）：Account Key に復旧キーのラップを足す。別の ADR
- Chrome 拡張での PRF の解錠（Chrome 122 からの、ホスト権限で Web の RP ID を名乗る仕組みで、PRF の値が取れるかを確かめてから）。[ADR 0023](0023-extension-passkey-prf-unlock.md) で提案中
- 同期するパスキーと同期しないパスキーを、サーバの側で見分けて扱いを変える（WebAuthn の backup eligible のフラグ。たとえば、同期するパスキーでは PRF を有効にさせない設定）

## 参考

- [W3C: Web Authentication Level 3（PRF 拡張）](https://www.w3.org/TR/webauthn-3/#prf-extension)
- [FIDO Alliance: CTAP 2.1（hmac-secret 拡張）](https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-errata-20220621.html#sctn-hmac-secret-extension)
- [microsoft/webauthn: webauthn.h（Windows の WebAuthn API。v6 の `bEnablePrf`、v8 の `pPRFGlobalEval`）](https://github.com/microsoft/webauthn/blob/master/webauthn.h)
- [Chromium Issue 446157741: Use new Windows platform API support for PRF at MakeCredential time](https://issues.chromium.org/issues/446157741)（Chrome 147 で既定で有効）
- [bitwarden/clients#21998](https://github.com/bitwarden/clients/pull/21998)（Windows Hello は、登録のときに PRF の入力を渡さないと対応を返さない）
- [Apple Developer Forums: PRF の値がハイブリッドでずれる件](https://developer.apple.com/forums/thread/764730)
- [Yubico: A Developer's Guide to Deriving Keys with WebAuthn PRF](https://developers.yubico.com/WebAuthn/Concepts/PRF_Extension/Developers_Guide_to_PRF.html)
- [Bitwarden: Log in & Unlock with Passkeys](https://bitwarden.com/help/login-with-passkeys/)、[Bitwarden Security Whitepaper](https://bitwarden.com/help/bitwarden-security-white-paper/)、[bitwarden/server: WebAuthnCredential.cs](https://github.com/bitwarden/server/blob/main/src/Core/Auth/Entities/WebAuthnCredential.cs)
- [public-webauthn: 拡張のページが RP ID を名乗れるようになる告知（Chrome 122）](https://lists.w3.org/Archives/Public/public-webauthn/2023Dec/0078.html)
