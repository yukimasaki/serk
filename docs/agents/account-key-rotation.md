# アカウントの鍵の再生成（エージェント向けの手順）

利用者に「アカウントの鍵を再生成したい」「鍵が漏れたかもしれない」と頼まれた AI エージェントが進める手順です。利用者向けの説明は [docs/help/account-key-rotation.md](../help/account-key-rotation.md) にあります。

## 最初に守ること

- **再生成とマスターパスワードの変更は、利用者に流してもらう。** `serk account rotate-key` と `serk account password` は、マスターパスワードと Secret Key をターミナル（`/dev/tty`）から読みます。エージェントは代わりに入力しません（[setup.md](setup.md) の「最初に守ること」と同じ）
- **秘密の値を会話に出さない。** 漏れた疑いのあるパスワードも、貼らせない・聞かない

## 1. 何が漏れた疑いかを聞く

次のどれかを 1 つずつ聞きます。

- マスターパスワード
- パスキー（盗まれた・無くしたデバイスやセキュリティキー）
- それ以外（デバイスのマルウェア、古いバックアップなど）

## 2. 順番を決める

| 状況 | 順番 |
|---|---|
| マスターパスワードも漏れた疑いがあり、まだ再生成を始めていない | ① `serk account password` でパスワードを変更 → ② `serk account rotate-key` で再生成 |
| 再生成の途中で、マスターパスワードの漏えいに気づいた | ① `serk account rotate-key` で今の再生成を完了 → ② `serk account password` → ③ もう一度 `serk account rotate-key` |
| パスワードは漏れていない | `serk account rotate-key` だけ |

途中かどうかは、利用者に `serk account rotate-key` を流してもらうと分かります（途中なら続きから進みます）。再生成のあいだは、パスワードの変更が `account_key_rotation_pending` で拒否されます。

## 3. パスキーを選ぶ

パスキーのあるアカウントでは、`serk account rotate-key` は始められず、WebUI に案内します。利用者に、WebUI の設定の画面の「アカウントの鍵」の行から始めてもらいます。WebUI では、削除するパスキーを選べます。盗まれた・無くした疑いのあるパスキーは、必ず削除してもらいます（残すと、PRF のロック解除を有効にし直したときに、そのパスキーで新しい鍵も開けます）。

公開鍵ラップで作成した Vault がある場合は、WebUI の［アカウントの鍵］から再生成を開始します。途中で止めた場合も、この画面の［続ける］から再開します。CLI で続ける操作は、公開鍵と署名鍵一覧の切り替えに対応した WebUI に案内します。

## 4. 終わったあと

- ほかのデバイスは、サーバのセッションが切れています。利用者に、各デバイスでログインし直してもらいます
- 再生成すると、すべての Vault の鍵が変わります。Windows サービスの方式では、`serk login --approval` でログインするデバイスは、エージェントが `serk agent deposit-vault <Vault ID>` で Vault ごとに保存し直し、利用者が WebUI と Windows Hello で承認します。パスワードで `serk login` するデバイスは、そのときに保存し直されます。どちらも、先に `serk logout` は流しません
- パスキーでのロック解除と復旧キーは、設定し直してもらいます
- Windows サービスを使う場合は、WebUI のペアリング（`serk agent pair-web --replace`）を新しいアカウントの鍵で更新し、Vault 作成用の公開鍵の登録（`serk account register-vault-creator`）を行います。ペアリングの更新は、移行を始める前に済ませます。エージェントが `serk agent pair-web --replace` を流し、利用者が WebUI の［更新を開始］と Windows Hello の承認を行います（[セットアップ](setup.md#6-c-windows-サービスと-webui-をペアリングするwindows-hello-を使う-wsl)）
