# 0012. 既存のアカウントの KDF のコストを、ログインのときに上げる（2 段の鍵導出）

- 状態: 決定
- 日付: 2026-12-09
- 関連: [ADR 0003](0003-zero-knowledge-crypto-and-key-derivation.md)、[ADR 0006](0006-aead-cipher-xchacha20-poly1305.md)、[ADR 0007](0007-server-auth-derived-auth-key.md)、[ADR 0009](0009-delta-sync-and-encrypted-local-cache.md)、[#34](https://github.com/yukimasaki/serk/issues/34)、[#17](https://github.com/yukimasaki/serk/issues/17)

## 背景

### 今の鍵導出と鍵の階層

- クライアントは `Argon2id(マスターパスワード, kdf_salt, コスト)` の出力を IKM、Secret Key を salt にして HKDF-SHA256 の Extract を行い、Expand で Master Key（`serk/v1/master-key`）と Auth Key（`serk/v1/auth-key`）を作る（`serk-core` の `kdf::derive_keys`）
- Vault Key は Vault ごとに Master Key で直接ラップし、`vaults.wrapped_key` に置く。AAD は `record_kind = vault-key` と `vault_id`（ADR 0006）。Account Key のような中間の鍵は無い
- サーバは Auth Key に、サーバ側の Argon2id（`users.verifier_*`）を当てた検証子だけを持つ
- ログインの前に、クライアントは `POST /api/v1/auth/kdf-params` で `users.kdf_*`（Argon2id のコストとソルト）を取る。存在しないアカウントには、サーバ固有の秘密とメールアドレスから作ったダミーのソルトと、既定のコストを返す
- CLI は `kdf-params` の応答を `account.json` に控え、オフラインの `serk unlock` でもその値で鍵を導出する。WebUI はメモリだけに持つ

### 解きたいこと

#17 の変更（ブランチ `feat/15-17-13-server`、未マージ）は、既定のコストを DB を作った最初の起動で `server_settings` に記録して固定した。既定を変えると、登録済みのアカウントは古いコストを、存在しないアカウントは新しいコストを返し、`kdf-params` の応答から登録済みかが分かってしまうため。その結果、既存の DB ではコストを上げられない。

#34 の合格ラインは次の 3 つ。

1. 管理者が既定のコストを上げると、各アカウントは次のログインで新しいコストに切り替わる
2. 切り替えの途中で失敗しても、利用者が Vault を開けなくなることは無い
3. ログイン前の応答から、アカウントがあるかどうかが分からないままである

今の 1 段の導出のままでは、1 と 3 が両立しない。コストを上げたアカウントの `kdf-params` の応答は、ある時点で変わる。存在しないアカウントへの応答は、利用者の操作に合わせて変えようが無い。同じメールアドレスを日をおいて問い合わせる攻撃者は、応答が変わったかどうかで登録済みかを知る。ダミーのコストを分布に合わせて散らしても、時間を追った観測は防げない。

2 段の導出にするか、1 段のまま合格ライン 3 を緩めるかを比べ、合格ライン 3 を保つ 2 段の導出に決めた（1 段にすると、#17 で既定を固定した目的である、登録済みかを隠すことを手放すため）。

### #17 で採らなかった案

#17 の記録（Issue 本文、コミットメッセージ、ADR 0007 への追記）には、検討して採らなかった案は書かれていない。固定にした理由（既定を変えると登録済みかが分かる）と、残した課題（コストを上げる仕組みが要る）だけが書かれている。本 ADR の「却下した案」に、この ADR で比べた案を書く。

## 決定

### 1. 鍵導出を 2 段に分ける

ログインの前に要る段（第 1 段）と、ログインのあとに取る段（第 2 段）に分ける。コストを上げるのは第 2 段だけにする。

```text
第 1 段（今のまま。コストは DB ごとに固定、#17）
  s1        = Argon2id(マスターパスワード, kdf_salt, base_cost)
  prk1      = HKDF-Extract(salt = Secret Key, IKM = s1)
  Auth Key  = HKDF-Expand(prk1, "serk/v1/auth-key")          … 今と同じ値
  （v1 の Master Key = HKDF-Expand(prk1, "serk/v1/master-key")）

第 2 段（新しい。コストは上げられる。パラメータはログインのあとに取る）
  seed      = HKDF-Expand(prk1, "serk/v2/master-kdf-input")
  s2        = Argon2id(seed, master_kdf_salt, master_cost)
  prk2      = HKDF-Extract(salt = Secret Key, IKM = s2)
  Master Key = HKDF-Expand(prk2, "serk/v2/master-key")
```

- `kdf-params` の応答（`base_cost` と `kdf_salt`）は、登録したときから変わらない。存在しないアカウントへのダミーの応答も、メールアドレスごとに変わらない。だから、時間を追って問い合わせても、応答から登録済みかは分からない（合格ライン 3）
- 第 2 段のパラメータ（`master_cost`、`master_kdf_salt`）と鍵の世代（`master_key_generation`）は、ログインしたセッションにだけ返す
- Auth Key は第 1 段だけから作るので、第 2 段を変えても Auth Key は変わらない。ほかの端末のセッションは切れず、ログインに使う値もそのまま
- ラベルは用途ごとに分け、`v1` の Master Key と `v2` の Master Key が同じ値になることは無い

### 2. 攻撃にかかるコストと、サーバの検証子のコストを連動させる

サーバの DB と Secret Key を両方手に入れた攻撃者は、パスワードの候補 1 つごとに、次の 2 つのうち安いほうで当たりかを確かめられる。

- 検証子を照らす道：`base_cost` の Argon2id ＋ サーバの検証子の Argon2id（`verifier_cost`）
- ラップした Vault Key を開く道：`base_cost` の Argon2id ＋ 第 2 段の Argon2id（`master_cost`）

第 2 段だけを上げても、検証子の道が安いままなら効かない。そこで、管理者が設定するのは 1 つの目標（`SERK_KDF_TARGET`、Argon2id のメモリ・反復回数・並列度）とし、第 2 段と検証子の両方の目標に使う。

- 検証子は、ログインでサーバが Auth Key を受け取ったときに、目標より低ければ新しいソルトと目標のコストで作り直す（rehash on login）。クライアントの手は要らない。`users.verifier_*` は今もアカウントごとにコストを持っているので、列を足さずに済む
- 第 2 段は、クライアントがマスターパスワードを入力したとき（`serk login`、`serk unlock`、WebUI のログイン）に、目標より低ければ作り直す（4 節）
- `SERK_KDF_TARGET` が無いときは、どちらも作り直さない。管理者は、CLI と WebUI を v2 の導出ができる版に上げてから設定する（7 節）

### 3. サーバに置くものと API

`users` テーブルに列を足す（新しい migration。既存の行は NULL と 0 のまま）。

| カラム | 中身 |
|---|---|
| `users.master_kdf_memory_kib`、`users.master_kdf_iterations`、`users.master_kdf_parallelism` | 第 2 段のコスト。NULL なら v1（第 2 段なし） |
| `users.master_kdf_salt` | 第 2 段のソルト（16 バイト、クライアントが作る） |
| `users.master_key_generation` | Master Key の世代。`INTEGER NOT NULL DEFAULT 0`。第 2 段を作り直すたびに 1 増やす |

API を 2 つ足す（どちらも認証が要る）。

- `GET /api/v1/account/master-kdf`：`master_key_generation`、第 2 段のパラメータ（v1 なら `null`）、目標（設定が無ければ `null`）を返す
- `POST /api/v1/account/master-kdf`：第 2 段を切り替える。本文は `expected_generation`、新しい第 2 段のパラメータ、全 Vault の `{vault_id, generation, version, wrapped_key}` の並び

差分同期（`GET /api/v1/sync`）の応答にも `master_key_generation` を入れ、ほかの端末が切り替えに気づけるようにする。

### 4. 切り替えの手順（クライアント）

1. マスターパスワードから第 1 段を導出し、今の世代の Master Key で Vault Key を取り出せることを確かめる（今のログイン・解錠と同じ）
2. `GET /account/master-kdf` で目標と今の値を比べる。目標が高ければ続ける。目標がクライアントの上限（下記）を超えていれば、切り替えずに今の値のまま使う
3. 新しい `master_kdf_salt` を CSPRNG で作り、目標のコストで新しい Master Key を導出する
4. 全 Vault の Vault Key を新しい Master Key でラップし直す。AAD は今と同じ（`record_kind = vault-key`、`vault_id`）。ラップし直したものを、新しい Master Key で 1 つずつ取り出し、元の Vault Key と一致することを送る前に確かめる
5. CLI は、送る前に `account.json` に新しいパラメータを書き、今のパラメータを `kdf_previous` として残す（6 節）
6. `POST /account/master-kdf` を送る。成功したら、鍵束やエージェントに置いた鍵を新しい世代に入れ替え、`kdf_previous` を消す

Vault Key そのものは変えない。アイテムと履歴の暗号文、Vault のメタデータは作り直さない（Bitwarden も、KDF を変えたときに鍵をローテーションせず、Vault のデータを暗号化し直さない。下の参考を参照）。

クライアントは、`kdf-params` と `master-kdf` の値に下限と上限を持つ。下限は、サーバが値を下げて弱い鍵を作らせることを防ぐ。CLI は `account.json` に控えた値より低い第 2 段のコストを受け付けない。上限は、サーバが極端なメモリを要求して端末を止めることを防ぐ。WebUI は WASM のメモリの都合で上限を CLI より低く置くことがある（具体的な値は実装の Issue で決める）。

### 5. 原子性（サーバ）

`POST /account/master-kdf` は、1 つの DB トランザクションで次を行う。

- `users.master_key_generation` が `expected_generation` と一致することを確かめる。違えば 409 `master_key_changed`
- 本文の Vault の並びが、そのユーザーの Vault の集合と過不足なく一致し、各 Vault の `generation` と `version` が今の値と一致することを確かめる。違えば 409 `version_conflict`（クライアントは同期し直して 1 からやり直す）
- 全 Vault の `wrapped_key` を置き換え、`version` と `sync_cursor` を新しい `sync_seq` に進める（ほかの端末は差分同期で新しいラップを受け取る）
- 第 2 段のパラメータを書き、`master_key_generation` を 1 増やす

トランザクションが途中で失敗・切断すれば何も変わらず、旧い Master Key で開ける。コミットしたあとは、新しい Master Key で開ける。どちらでもない状態は DB に残らない（合格ライン 2）。

送ったラップが正しいかを、サーバは確かめられない（ゼロ知識）。誤ったラップを受け付けると Vault が開けなくなるので、4 節の手順 4 で、送る前に必ずクライアントが取り出して確かめる。`serk-core` のネイティブと WASM の golden vector に、第 2 段の導出を足す。

### 6. 複数の端末と、クライアント側の途中の失敗

- **2 つの端末が同時に切り替える**：先にコミットしたほうが勝つ。後から送ったほうは `expected_generation` が合わず 409 になり、`GET /account/master-kdf` で新しいパラメータを取って Master Key を導出し直す。目標に届いているので、もう切り替えない
- **切り替えの最中に、別の端末が Vault を作る・Vault Key をラップし直す**：`POST /vaults` と `wrapped_key` を変える `PATCH /vaults/{id}` に `master_key_generation` を必須で付けさせ、合わなければ 409 `master_key_changed` で断る。古い Master Key でラップした Vault が混ざることを防ぐ。付けていない要求は、アカウントが一度も切り替えていない（世代 0）ときだけ受け付ける（7 節）
- **ほかの端末が古い Master Key を持っている**：Auth Key は変わらないので、セッションは切れない。Vault Key も変わらないので、取り出し済みの Vault Key で読み書きを続けられる（WebUI のメモリ、Windows のエージェントに預けた Vault Key）。Master Key で取り出し直すときに、差分同期の `master_key_generation` が手元と違えば、パスワードを聞いて新しいパラメータで導出し直す。CLI の `keyring` の方式では、鍵束の Master Key（既定 15 分）が古くなるので、次の取り出しでパスワードを聞き直す
- **エージェントの方式**：エージェントに預けた Vault Key は変わらないので、預け直さなくてよい。今の CLI は Vault の `version` が進むと鍵が古いとみなして預け直しを求める（`AgentConfig::stale_vaults`）ので、第 2 段の切り替えで進んだ `version` では預け直しを求めないようにする（区別のしかたは実装の Issue で決める）
- **サーバはコミットしたが、クライアントが結果を受け取る前に落ちた**：手順 5 で `account.json` に新しいパラメータと `kdf_previous` を両方書いてあるので、次の解錠で新しいほうを試し、取り出せなければ `kdf_previous` で試す。オンラインなら `GET /account/master-kdf` で正しい世代を取り直す。どちらの順で落ちても、オフラインのキャッシュを開ける

### 7. 移行と互換

- 既存のアカウントは v1（第 2 段なし、世代 0）のまま動く。migration は列を足すだけで、既存の暗号文・ラップ・検証子を書き換えない
- 暗号エンベロープの形式（`v1:xchacha20poly1305`）と AAD は変えない。変わるのは、Master Key をどう導出するか（鍵導出の版）だけで、それはアカウントの第 2 段のパラメータの有無（NULL なら v1、値があれば v2）で表す。エンベロープの版を上げる理由は無い
- 新しく登録するアカウントは、`SERK_KDF_TARGET` があれば最初から v2 で作る（登録の本文に第 2 段のパラメータを足す）。無ければ今と同じ v1 で作る
- 旧い版のクライアントは v2 の導出ができない。新しい版のクライアントが切り替えると、同じアカウントの旧い版のクライアントは Vault Key を取り出せなくなる。そのため `SERK_KDF_TARGET` は既定で無効にし、管理者がクライアントを上げてから設定する。旧い版のクライアントが世代を付けずに Vault を作ろうとすると、世代 1 以上のアカウントでは 409 で断られ、版を上げるよう案内される
- `base_cost`（第 1 段）は #17 のとおり DB ごとに固定のまま。上げられるのは第 2 段だけ
- 将来マスターパスワードの変更を入れるときは、第 1 段が変わって Auth Key も変わる。同じ API に「新しい検証子のための Auth Key」を足せば、この ADR の原子性と世代の仕組みをそのまま使える。`kdf_salt` を変えずに済ませれば、`kdf-params` の応答も変わらない

### 8. ADR 0003 と 0007 との関係

- ADR 0007 の「Stretched Key を HKDF で Master Key と Auth Key に分ける」は、v2 では「第 1 段から Auth Key、第 2 段から Master Key」に変わる。Auth Key の作り方は変わらない
- ADR 0006 の「パラメータをアカウントのメタデータに保存し、将来引き上げられるようにする」を、この ADR で具体化する
- ADR 0007 の決定 1 に、この ADR への参照を足した

## 却下した案

- **1 段のまま、ログインでコスト全体を作り直す（Auth Key も変える）**：Bitwarden と同じ形で実装は小さい。しかし `kdf-params` の応答が切り替えの時点で変わるので、時間を追って問い合わせると登録済みかが分かる。#34 の合格ライン 3 を満たせない
- **1 段のまま、存在しないアカウントへのダミーのコストを、登録済みのアカウントのコストの分布に合わせて散らす**：ある時点の 1 回の問い合わせでは見分けにくくなる。しかし、登録済みのアカウントは利用者のログインに合わせてコストが変わり、存在しないアカウントのダミーはそれをまねられない。時間を追った観測で分かる。分布の作り方も、統計で見分けられないことの確かめも難しい
- **既定を変えたら、存在しないアカウントにも新しいコストを返し、登録済みかが分かることを受け入れる**：1Password も、登録済みかを確かめられることを認めている（下の参考）。しかし #34 の合格ラインに反する。自前で運用するサーバで、誰が使っているかを外から確かめられることは避けたい
- **第 2 段をログインの前に取る**：取れば、`kdf-params` と同じく応答が変わり、登録済みかが分かる
- **第 2 段を `s1` ではなくマスターパスワードから計算する**：攻撃にかかるコストは同じだが、クライアントがパスワードを第 2 段の計算が終わるまで持ち続けることになる。`seed` から続けて計算すれば、第 1 段のあとにパスワードを消せる
- **Account Key（アカウントごとの中間の対称鍵）を足し、切り替えでは Account Key だけをラップし直す**：切り替えで送るものが 1 つになり、Bitwarden や 1Password と同じ形になる。しかし、Account Key を入れるために全 Vault の `wrapped_key` を一度作り直す必要があり、AAD に新しい `record_kind` も要る。個人から小規模チームの規模では Vault の数は少なく、全 Vault を 1 つのトランザクションで置き換えて足りる。チームの共有（X25519 の鍵の組）を設計するときに、Account Key と合わせて決め直す
- **旧い世代のラップをしばらくサーバに残し、切り替えに失敗したときに戻せるようにする**：戻す道はできるが、残しているあいだは、DB が流出したときに旧い（安い）コストのラップを攻撃できる。切り替えの意味が、残す期間だけ無くなる。代わりに、送る前にクライアントが取り出して確かめる（5 節）

## 実装の段取り

Issue は次の 4 つに分ける。上から順に進める。

1. **`serk-core`：第 2 段の導出**。`derive_keys` に v2 を足し（v1 の値は変えない）、ネイティブと WASM の golden vector を足す。クライアントの下限・上限の検査も入れる
2. **`serk-server`：列・API・検証子の作り直し**。migration、`GET`/`POST /account/master-kdf`、差分同期の `master_key_generation`、`POST /vaults` と `PATCH /vaults/{id}` の世代の照合、ログインでの検証子の作り直し、`SERK_KDF_TARGET`。#17 の変更（`pinned_client_kdf`）がマージされてから着手する
3. **CLI：切り替えと世代の追従**。`login`・`unlock` での切り替え、`account.json` の `kdf_previous`、世代が変わったときの導出し直し、第 2 段の切り替えで Vault の `version` が進んでもエージェントに預け直しを求めないようにする
4. **WebUI：切り替えと世代の追従**。ログインでの切り替え（WASM のメモリが足りなければ切り替えずに続ける）、ロックの解除で新しいパラメータを使う

## 参考（ほかの製品の実例）

2026-12-09 に公式の文書で確かめた。

- Bitwarden：KDF を変えると、保護された対称鍵を暗号化し直し、認証用のハッシュを更新する。対称鍵はローテーションしないので、Vault のデータは暗号化し直さない（"Changing the KDF algorithm re-encrypts the protected symmetric key and updates the authentication hash, much like a normal master password change." "The symmetric encryption key is not rotated, however, so vault data is not re-encrypted."）。PBKDF2 の最低値の引き上げでは、マスターパスワードで解錠・ログインしたときに自動で引き上げ、ほかのクライアントでログインし直す必要は無いと書いている
  https://bitwarden.com/help/kdf-algorithms/
- 1Password：アカウントパスワードか Secret Key を変えても personal keyset は作り直さず、personal keyset を暗号化している Account Unlock Key（AUK）だけが変わる（Appendix A.5）。2023-01-27 より前に作ったアカウントは、アカウントパスワードか Secret Key を変えるまで低い反復回数のまま（脚注 14、現行は PBKDF2-HMAC-SHA256 の 650,000 回）。メールアドレスが登録済みかを確かめられることを認め、防げていると考えていたが設計の誤りで撤回すると書いている（Appendix A.11）
  https://1passwordstatic.com/files/security/1password-white-paper.pdf
  https://support.1password.com/pbkdf2/

確かめていないこと：Bitwarden で KDF を変えたときにほかの端末のセッションが切れるか（上の文書には書かれていない）、Bitwarden の prelogin の応答が存在しないアカウントをどう扱うか。
