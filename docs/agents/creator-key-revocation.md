# 署名鍵の交換と失効（エージェント向けの手順）

利用者に「Windows サービスを入れ直した」「デバイスを無くした」「Vault 作成用の署名鍵が漏れたかもしれない」と頼まれた AI エージェントが進める手順です。設計は [ADR 0020](../adr/0020-vault-creation-with-windows-agent.md) の「署名鍵の交換・失効」にあります。

署名鍵は、Windows サービスが Windows Hello の承認で Vault を作るときに使います。失効すると、その鍵で作成した Vault のうち、まだ鍵をローテーションしていないものは開けなくなります。

## 最初に守ること

- **`--force` を自分の判断で付けない。** `serk account revoke-creator-key --force` は、開けなくなる Vault があっても失効します。署名鍵が漏れたと利用者が判断し、開けなくなる Vault の名前を見たうえで、利用者が自分のターミナルで実行します
- **失効は、どの構成でも利用者のターミナルで流してもらう。** `serk account revoke-creator-key` は、Windows Hello を使う WSL でもマスターパスワードを制御端末（`/dev/tty`）から読みます。エージェントは代わりに入力しません（[setup.md](setup.md) の「最初に守ること」と同じ）
- **Vault の鍵のローテーションは、利用者が WebUI で行う。** Vault を選び、鍵のローテーションを実行します。パスワードでログインしたデバイスなら、利用者のターミナルで `serk vault rotate-key <Vault>` を流しても構いません。`serk login --approval` でログインしたデバイスでは、CLI は `この Vault の操作は WebUI で行ってください` で止まります
- **承認ウィンドウと承認ページには、失効とは表示されない。** 失効の途中で出る Windows Hello の画面は「解錠」、パスキーの画面は「ログイン」の承認として表示されます。利用者に、失効のコマンドを流したターミナルの表示と合わせて確認してもらいます

## 計画して交換する

1. 古い署名鍵の ID を控えます。`serk account list-vault-creators` が、登録済みの署名鍵を、登録したデバイスの名前・日時・その鍵で作った Vault の数・失効済みか（失効日時）と一緒に表示します（`--json` でも出せます）。新しい鍵を登録する前に控えると、どれが古い鍵かを取り違えません。デバイスの名前と日時はサーバの記録で、認証されません（鍵の ID・公開鍵・状態は一覧の MAC で認証されます）
2. 新しい Windows サービスのデバイスで、エージェントが `serk account register-vault-creator` を流し、新しい署名鍵を登録します。利用者は WebUI のパスキーと Windows Hello で承認します。古いサービスでは Vault を作成しません
3. `serk account revoke-creator-key <古い ID>` を実行します。古い鍵で作成した Vault が残っていれば、失効せずに止まり、Vault の名前を表示します
4. 表示された Vault ごとに、鍵をローテーションします（上の「最初に守ること」のとおり、WebUI か利用者のターミナル）
5. もう一度 `serk account revoke-creator-key <古い ID>` を実行します。ローテーションした Vault は、失効のあとも開けます

## 署名鍵が漏れたとき

1. 信頼できるデバイスで `serk account revoke-creator-key <漏れた ID>` を実行します。Vault が残っていなければ、これで失効します
2. 止まったら、表示された Vault を利用者に見せ、次のどちらにするかを利用者が決めます
   - 先に移す：表示された Vault の鍵をローテーションしてから失効します。データは失われません
   - すぐに失効する：利用者が `serk account revoke-creator-key <漏れた ID> --force` を実行します。表示された Vault は開けなくなり、ローテーションもできません
3. `--force` では、開けなくなる Vault の表示のあとに、本人の承認を新しく求めます。Windows サービスを使うデバイスでは Windows Hello、パスキーのあるアカウントではパスキー、どちらも無ければマスターパスワードの再入力です。復旧コードでは代えられません
   - Windows Hello の承認を断ると、Windows サービスはロックされたままになります。エージェントが `serk unlock` を流し、利用者が Windows Hello でロックを解除します
   - `このサーバは --force に対応していません` で止まったら、サーバを更新してから実行します
4. Vault の鍵も漏れた疑いがあれば、その Vault の鍵もローテーションします。失効で開けなくなった Vault はローテーションできないので、失効の前に行います

## サーバを復元したあとに失効し直す

バックアップのあとに失効させた署名鍵は、復元すると、また使えるように戻ります。`serk account restore-vault-creators` で、復元の前の署名鍵一覧をサーバに戻します。失効も、あとから登録した署名鍵も戻ります。

**ふだんの設定で `serk purge` を流す前に行います。** デバイスに残した一覧の写しを使うので、先に削除すると戻せません。

コマンドは、どれも利用者が自分のターミナルで流します。**復元したかの確認には、エージェントが代わりに答えません。** 復元していないのに一覧が古いなら、サーバが古い状態を見せている疑いがあるので、続けずにサーバの管理者に連絡します。

1. 復元したことを運用者に確認します
2. ふだんの設定でログインします。`サーバの署名鍵一覧（バージョン …）が、このデバイスのチェックポイント（バージョン …）より古くなっています` 、`…このデバイスで失効を確認した署名鍵が、失効になっていません`、`巻き戻しの疑い` で止まっても、ログインの記録は残るので、次に進みます

   ```sh
   serk login
   ```

3. 一覧を戻します。戻す内容が表示されるので、確認してから `y` を入れます。ほかにも失効させる署名鍵があれば、`--revoke <署名鍵の ID>` を付けます

   ```sh
   serk account restore-vault-creators
   ```

   - `失効した署名鍵で作成した Vault が … 個あります` で止まったら、利用者が WebUI で復元を確認し（[バックアップから復元する](../server-container.md#バックアップから復元する) の 6）、表示された Vault のうち心当たりのあるものの鍵をローテーションしてから、もう一度実行します。`--force` を付けると、表示された Vault は開けなくなります。付けるかは利用者が決めます
   - `アカウントの鍵の再生成が途中です` で止まったか、アカウントの鍵を再生成している途中のバックアップに戻したときは、先に利用者が WebUI で復元を確認し、［アカウントの鍵］で再生成を終えてから、もう一度実行します。`serk purge` は流しません
   - `署名鍵一覧を途中まで戻しました` か `ほかのデバイスが署名鍵一覧を変えました` で止まったら、もう一度実行します
   - `Windows サービスのチェックポイントを更新するには…` と出たら、エージェントが `serk trust-creator-checkpoint --local` を流し、利用者が WebUI と Windows Hello で承認します
4. `serk account list-vault-creators` で、失効させた署名鍵がすべて `失効済み` なのを確認します。戻るのは、このデバイスが最後に確認した分までです。ほかのデバイスで失効させたものが `有効` なら、`serk account revoke-creator-key <署名鍵の ID>` で失効させます。WebUI と Chrome 拡張機能に `失効した署名鍵が、サーバで有効に戻っています` か `失効した署名鍵 … 個が、有効に戻っています` と出ていたら、WebUI は次の同期、Chrome 拡張機能はログインし直すと消えます
5. 2 で止まっていたら、もう一度 `serk login` を流します。`巻き戻しの疑い` でまた止まるときは、[バックアップから復元する](../server-container.md#バックアップから復元する) の 6 の「CLI」に進みます

### 一覧の写しが無いとき

`このデバイスに復元の前の署名鍵一覧がないため、戻せません` で止まったら、別の設定フォルダを使い、Windows サービスに接続せずに失効します。写しは、`restore-vault-creators` のあるバージョンの CLI で一度同期すると残ります。`serk purge` で消えます。

**すべての行の先頭に `SERK_HOME=...` を付けます。** 付け忘れると、ふだんの設定に対して動きます。

1. 利用者が WebUI で復元を確認し（[バックアップから復元する](../server-container.md#バックアップから復元する) の 6）、［設定］の「署名鍵のチェックポイント」の［エクスポート］で `serk-creator-checkpoint.json` を保存します
2. まだ無いフォルダを指定して、ログインします

   ```sh
   SERK_HOME="$HOME/.config/serk-revoke" serk login --server https://serk.example.com --email dev@example.com --no-agent
   ```

   `署名鍵一覧の確認済みのバージョンがありません` で終わっても、ログインは済んでいるので、次に進みます
3. チェックポイントを取り込み、失効します。Windows に保存したファイルは、WSL 側のパス（`/mnt/c/...`）で指定します。署名鍵の ID は、`list-vault-creators` で確認します

   ```sh
   SERK_HOME="$HOME/.config/serk-revoke" serk trust-creator-checkpoint <保存したファイル>
   SERK_HOME="$HOME/.config/serk-revoke" serk account list-vault-creators
   SERK_HOME="$HOME/.config/serk-revoke" serk account revoke-creator-key <署名鍵の ID>
   ```

   Vault が残っていて止まったら、上の「署名鍵が漏れたとき」の 2 と同じように決めます。漏えいを疑った鍵なら、心当たりのある Vault だけをローテーションします
4. 片付けます。`--yes` を付けずに流し、表示されたフォルダが `serk-revoke` なのを確認してから `y` を入れます

   ```sh
   SERK_HOME="$HOME/.config/serk-revoke" serk purge
   ```

   ふだんの設定のセッションと、Windows サービスに保存した鍵は消えません。**`SERK_HOME` を付け忘れると、ふだんの設定で保存した鍵がすべて消えます。** そのときは、Vault ごとに `serk agent deposit-vault <Vault ID>` で保存し直します

そのあと、ふだんの設定と Chrome 拡張機能の復元に進みます。

## 終わったあと

- ほかのデバイスは、次の同期で失効を反映します。Windows サービスの方式で `署名鍵を、今の署名鍵一覧で確認できません` と出たら、エージェントが `serk trust-creator-checkpoint --local` を流し、利用者が WebUI と Windows Hello で承認します。失効していない署名鍵で作った Vault は、そのあと使えます
- WebUI で鍵をローテーションした Vault は、Windows サービスに保存した鍵が古くなります。エージェントが `serk agent deposit-vault <Vault ID>` と `serk unlock` を流し、利用者が WebUI と Windows Hello で承認します（[setup.md の 6-b](setup.md#6-b-ログインとロック解除)）
