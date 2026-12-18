# 署名鍵の交換と失効（エージェント向けの手順）

利用者に「Windows サービスを入れ直した」「端末を無くした」「Vault 作成用の署名鍵が漏れたかもしれない」と頼まれた AI エージェントが進める手順です。設計は [ADR 0020](../adr/0020-vault-creation-with-windows-agent.md) の「署名鍵の交換・失効」にあります。

署名鍵は、Windows サービスが Windows Hello の承認で Vault を作るときに使います。失効すると、その鍵で作成した Vault のうち、まだ鍵をローテーションしていないものは開けなくなります。

## 最初に守ること

- **`--force` を自分の判断で付けない。** `serk account revoke-creator-key --force` は、開けなくなる Vault があっても失効します。署名鍵が漏れたと利用者が判断し、開けなくなる Vault の名前を見たうえで、利用者が自分の端末で実行します
- **失効とローテーションは、利用者に流してもらう。** どちらもマスターパスワードを端末（`/dev/tty`）から読みます。エージェントは代わりに入力しません

## 計画して交換する

1. 古い署名鍵の ID を控えます。`serk account revoke-creator-key list` のように登録の無い ID を指定すると、何も失効せずに、登録済みの ID を表示して止まります。新しい鍵を登録する前に控えると、どれが古い鍵かを取り違えません
2. 新しい Windows サービスで `serk account register-vault-creator` を実行し、新しい署名鍵を登録します。古いサービスでは Vault を作成しません
3. `serk account revoke-creator-key <古い ID>` を実行します。古い鍵で作成した Vault が残っていれば、失効せずに止まり、Vault の名前を表示します
4. 表示された Vault ごとに `serk vault rotate-key <Vault>` を実行します（パスキーのあるアカウントで断られたら、WebUI でローテーションします）
5. もう一度 `serk account revoke-creator-key <古い ID>` を実行します。ローテーションした Vault は、失効のあとも開けます

## 署名鍵が漏れたとき

1. 信頼できる端末で `serk account revoke-creator-key <漏れた ID>` を実行します。Vault が残っていなければ、これで失効します
2. 止まったら、表示された Vault を利用者に見せ、次のどちらにするかを利用者が決めます
   - 先に移す：`serk vault rotate-key <Vault>` で移してから失効します。データは失われません
   - すぐに失効する：利用者が `serk account revoke-creator-key <漏れた ID> --force` を実行します。表示された Vault は開けなくなり、ローテーションもできません
3. `--force` では、開けなくなる Vault の表示のあとに、本人の承認を新しく求めます。常駐エージェントを使う端末では Windows Hello、パスキーのあるアカウントではパスキー、どちらも無ければマスターパスワードの再入力です
4. Vault の鍵も漏れた疑いがあれば、その Vault を `serk vault rotate-key` でローテーションします

## 終わったあと

- ほかの端末は、次の同期で失効を反映します
