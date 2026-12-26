# serk への移行（エージェント向けの手順）

利用者に「serk に移行して」「インポートして」と頼まれた AI エージェントが、上から順に進める手順です。手で進める人も、そのまま読めます。
WebUI の［インポート］からこの文書に来たときも、ここから始めます。

## 最初に守ること

[setup.md の「最初に守ること」](setup.md#最初に守ること) と同じです。特に次を守ってください。

- 取り込み元のファイル（書き出したファイル、`.env`）と、参照を書き換えるファイルの中身を読まない。パスを `serk import` に渡すだけにする
- 取り込み元のマスターパスワードを会話で聞かない。エクスポート時にアプリが本人確認を求めたら、利用者がその画面で応じる
- `script`・`expect` などでターミナルを作って、入力を代行しない。`op signin` を代わりに実行せず、`OP_SESSION` の値も受け取らない
- 1Password アプリがロックされているときは、利用者が Windows のアプリで直接ロックを解除する

## 1. 前提を確認する

```sh
command -v serk && serk status --json
```

`serk status --json` は、次の形の JSON を 1 行で出します（値は例）。文の出力（`--json` なし）は人が読むためのもので、言い回しが変わるので解釈しない。

```json
{"logged_in":true,"server":"https://serk.example.com","origin":"https://serk.example.com","account_id":"AQEBAQEBAQEBAQEBAQEBAQ","email":"dev@example.com","session":true,"unlock_method":"keyring","unlocked":true,"policy":null,"agent_error":null,"cache":{"vaults":2,"items":14,"cursor":31},"undeposited_vaults":[]}
```

- `serk` が無い、`logged_in` が `false`（ログアウトしたあとも `false`）→ [setup.md](setup.md) から進める
- `origin` と `account_id` は、Windows の承認ウィンドウに出るサーバの URL とアカウント ID。アカウントの ID をまだ控えていなければ、2 つとも出ない（`serk sync` で控える）
- `serk status --json` が `--json` を知らないと言って失敗する → `--json` に対応する前の CLI なので、新しいリリースに上げるか、このリポジトリからビルドし直してから再実行する（[setup.md](setup.md)）
- `session` が `false` → サーバのセッションが切れている。取り込みの書き込みが失敗するので、WSL の Windows サービスの方式なら、エージェントが `serk login --approval --server <URL> --email <メール>` を流し、利用者が WebUI の承認ページでパスキーにより承認する。Linux と `--no-agent` の WSL なら、利用者が自分のターミナルで同じサーバとメールアドレスの `serk login` を流す
- `unlocked` が `false` → WSL の Windows サービスの方式なら、エージェントが `serk unlock` を流す（Windows Hello）。`undeposited_vaults` に ID があれば、使う Vault の鍵を `serk agent deposit-vault <Vault ID>` で 1 つずつ保存してもらう（WebUI で承認）。Linux と `--no-agent` の WSL なら、利用者に自分のターミナルで `serk unlock` を流してもらう。`unlocked` が `null` なら Windows サービスに接続していないので、`agent_error` を利用者に見せる
- `server` と `email` を利用者に見せ、取り込みたい先と同じかを確認する。WebUI の［インポート］から来たときは、1 行の指示に入っているサーバの URL と比べる。同じサーバでも、WebUI と CLI で別のアカウントにログインしていることがある
- 違っていたら、今の CLI の状態を削除せずに、別の状態のディレクトリでログインする。エージェントのシェルはコマンドごとに別のプロセスになることがあり、`export` が残らないので、`export` には頼らず、以下のコマンドはすべて先頭に `SERK_HOME=...` を付けて流す（利用者のターミナルでログインするなら、その 1 行も同じ）

```sh
# WSL の Windows サービスの方式（エージェントが流し、利用者が WebUI で承認する）
SERK_HOME="$HOME/.config/serk-import" serk login --approval --server https://serk.example.com --email dev@example.com

# Linux と --no-agent の WSL（利用者のターミナルで流す）
SERK_HOME="$HOME/.config/serk-import" serk login --server https://serk.example.com --email dev@example.com --no-agent
```

  `--no-agent` は、Windows Hello を使わない（Linux、または Windows Hello を使わないと決めた WSL）ときだけ付ける。`--approval` とは一緒に使えない。Windows Hello を使う WSL で `--no-agent` を付けると、鍵が Windows サービスではなく Linux の鍵束に置かれ、高機密の Vault の承認も効かない

  以降のコマンドも同じく先頭に `SERK_HOME=...` を付け、流す前に毎回 `SERK_HOME="$HOME/.config/serk-import" serk status --json` で `server` と `email` を確認する。違うアカウントのままだと、取り込み先を取り違える。

新しい通常 Vault が必要な Windows デバイスでは、移行前にパスキーで WebUI のロックを解除でき、Chrome 拡張機能と Windows サービスのペアリングが済んでいることを確認します。ペアリングがまだなら、エージェントが `serk agent pair-web` を流し、利用者が WebUI の［登録を開始］と Windows Hello の承認を行います（[セットアップ](setup.md#6-c-windows-サービスと-webui-をペアリングするwindows-hello-を使う-wsl)）。Vault 作成用の登録が初回なら、エージェントが `serk account register-vault-creator --initialize` を実行します。署名鍵一覧がすでにあるアカウントでは、信頼済みのチェックポイントを用意し、エージェントが `serk account register-vault-creator` を実行します。CLI が WebUI を開き、利用者はパスキー認証と Windows Hello の承認を行います。アカウントの鍵を再生成したデバイスは、[再生成後の手順](account-key-rotation.md#4-終わったあと)で WebUI のペアリングを更新します。

Windows Hello を使う構成で移行先を新しく作るときは、エージェントが `serk vault create <名前> --require-windows-hello` を実行し、利用者が Windows Hello で承認します。この経路には公開鍵ラップによる作成が有効なサーバが必要です。登録が足りなければ上の登録を済ませます。サーバが対応していなければ、WebUI で Vault を作って鍵を保存します（[setup.md の 7](setup.md#7-vault-を作る)）。Linux など Windows Hello を使わない構成では、従来の `serk vault create <名前>` を実行します。

## 2. 聞くこと（この順に、1 つずつ）

1. **どこから移すか**：1Password、Bitwarden・Vaultwarden、`.env` のどれか（複数でもよい。1 つずつ進める）
2. **どの Vault に入れるか**：`serk vault list --json` の `vaults` の `name`（と `sensitive` が `true` なら高機密であること）を見せて選んでもらう。`name` が `null` の Vault は名前を読めていないので、`serk unlock` のあとに再実行する（それでも `null` なら、ID で指定する。理由は [setup.md の 7](setup.md#7-vault-を作る)）。新しく作るなら名前を聞き、[setup.md の 7](setup.md#7-vault-を作る) の手順で作る
3. **移行後に使いたい機能**：Chrome 拡張機能の自動入力、TOTP（ワンタイムコード）の表示、`serk run` など。自動入力か TOTP が目的なら、移行を始める前に README の「取り込むもの・取り込まないもの」を読み、TOTP が移るかと URL の扱いを利用者に伝える

Windows サービスを使って高機密の Vault に取り込むときは、先に [setup.md の 7 の「毎回の承認」](setup.md#7-vault-を作る) を設定します。エージェントが `serk agent set-policy --from-marks --vault <Vault ID>` を流し、利用者が Windows Hello で承認します。

`serk import` は、高機密の Vault の毎回の承認を確認できるまで、1 件も書き込まずに止まります。止まったら、エージェントが、表示された `serk agent set-policy --from-marks --vault <Vault ID>` を流します。設定済みなら、承認ウィンドウは出ずに終わり、そのまま取り込めます。拡張機能で使う Vault を変えたあとなど、設定済みの Vault でも止まることがあります。

`set-policy` が失敗したら、その Vault への取り込みは保留し、理由を利用者に伝えます。利用者が承認しなかったのなら、再実行しません。鍵が原因なら、表示に従って進めます。

| 表示 | エージェントがすること | 利用者がすること |
|---|---|---|
| `今の世代の鍵が保存されていません` | `serk agent deposit-vault <Vault ID>` を流し、`set-policy` を再実行する | WebUI と Windows Hello で承認する |
| `鍵の値が食い違っています`・`復元できない鍵があります` | 利用者に伝えてから、`serk agent forget --vault <Vault ID>` でその Vault の鍵を削除する。続けて、上の行と同じ | 鍵を削除してよいかを答える。WebUI と Windows Hello で承認する |
| `別のアカウントか、別の SERK_HOME` を含む | 止める。ほかの設定で保存した鍵なので、エージェントの判断で削除しない | その設定を使っているかを確認する |

## 3. 1Password から移す

`serk import 1password` で取り込みます。保管庫の一覧を見せて、取り込む保管庫と入れる先の Vault を利用者に選んでもらい、選んだものだけを取り込みます。何をどう変えるかは CLI が決めるので、エージェントは一覧を見せ、コマンドを流し、結果を伝えます。

流す順は次のとおりです。

```sh
serk vault list --json                                   # 1. serk の Vault（入れる先）
serk import 1password --list --json                      # 2. 1Password の保管庫（値は読まない）
# 3. 利用者に、取り込む保管庫と入れる先の Vault を選んでもらう
serk import 1password --map "<保管庫>=<Vault の ID>" \
  --ref-map ~/serk-import/op-refs.tsv --json             # 4. 選んだ保管庫だけを取り込む（保管庫ごとに --map を繰り返す）
# 5. 結果を見せる
serk import rewrite-refs <ファイル>… --ref-map ~/serk-import/op-refs.tsv --dry-run --json   # 6. 置き換える件数を見る
serk import rewrite-refs <ファイル>… --ref-map ~/serk-import/op-refs.tsv --json             #    了承を得て置き換える
```

0. 読み元を決め、対応表を置く所有者だけが読めるフォルダを作る（`op` から読むときも作る）

```sh
mkdir -p -m 700 ~/serk-import && chmod 700 ~/serk-import
```

   - **WSL では Windows Hello を使う。** 利用者に、Windows の 1Password の設定 → 開発者 →「1Password CLI と連携」がオンになっていることを確認してもらう。エージェントは `op.exe` を次の順で探し、下の 2・4 のコマンドに `--op "<見つけたパス>"` を付ける。見つからない場合は 1PUX に進む

       ```sh
       command -v op.exe
       ls /mnt/c/Users/*/AppData/Local/Microsoft/WinGet/Packages/AgileBits.1Password.CLI_*/op.exe
       ```

   - WSL 以外で 1Password CLI とデスクトップアプリを連携済みなら、エージェントが下の 2・4 を流す。WSL でも同様にエージェントが実行し、承認画面が出たら利用者が内容を確認して承認する。Windows ではプロセスごとに承認が必要になる場合がある。承認が何度も出る場合は 1PUX に進む
   - **手動サインインが必要な場合や、CLI とアプリを連携できない場合は 1PUX を使う。** 利用者が 1Password アプリの「データをエクスポート」で 1PUX（`.1pux`）を選んで保存し、保存先を伝える。1PUX は暗号化されていない全データなので、保存先は OneDrive などの同期フォルダを避けてもらう。エージェントが利用者の了承を得て、[4 の 2](#4-bitwardenvaultwarden-から移す) と同じ手順で `~/serk-import` に移す。2・4 のコマンドでは、`1password` の直後に移動先のファイルのパスを渡す
     - 業務の保管庫を移す前に、「会社のルールで、業務の資格情報を個人のツールに複製してよいですか？」と 1 回確認する
     - 業務アカウント（Business など）では、管理者の設定により書き出せない、または個人の保管庫しか書き出せないことがある。その保管庫は、`op` の経路（上の手順）に戻すか、移さないかを利用者に選んでもらう
   - **1PUX を使えず、利用者が手動サインインを選んだ場合**は、サインインと 2・4 の各コマンドをつないだ 1 行を作り、利用者が自分のターミナルで実行する。利用者から受け取るのは結果の JSON だけ。エージェントは `op signin` を実行せず、`OP_SESSION` の値も受け取らない
     - 利用者のログインシェル（`getent passwd "$USER" | cut -d: -f7`）に合うコマンドを渡す。4 のコマンドは、3 で決めた `--map` と `--ref-map` を埋める。WSL で手動サインインする場合は、Linux 版の `op` を `--op` で指定する
     - サインインが失敗したときに取り込みが始まらないよう、サインインの終了コードを確認する次の形を使う

```sh
# bash・zsh（WSL では各 serk コマンドに --op "$(command -v op)" を付ける）
signin=$(op signin) && eval "$signin" && serk import 1password --list --json
signin=$(op signin) && eval "$signin" && serk import 1password --map "Private=<Vault の ID>" --ref-map ~/serk-import/op-refs.tsv --json
# fish（WSL では各 serk コマンドに --op (command -v op) を付ける）
set signin (op signin) && eval $signin && serk import 1password --list --json
set signin (op signin) && eval $signin && serk import 1password --map "Private=<Vault の ID>" --ref-map ~/serk-import/op-refs.tsv --json
```

1. serk の Vault を確認する。`{"vaults":[{"id":…,"name":…,"items":<件数>,"sensitive":…}]}` の形で出る。`name` が `null` の Vault は名前を読めていないので、`serk unlock` のあとに再実行する（それでも `null` なら、ID で指定する。理由は [setup.md の 7](setup.md#7-vault-を作る)）

```sh
serk vault list --json
```

2. 1Password の保管庫の一覧を出す。値は読まない（`op` では `op vault list` と、保管庫ごとの `op item list` を呼ぶ。`op item get` は呼ばない）

```sh
serk import 1password --list --json                              # op から
serk import 1password ~/serk-import/<ファイル>.1pux --list --json    # 1PUX から
```

   `op` が見つからない、サインインしていないときは、何をすればよいかが出て止まるので、そのまま利用者に伝える

3. 2 つの一覧を利用者に見せ、選んでもらう
   - 1Password の保管庫は、名前（`name`）、アイテム数（`items`）、取り込める数（`importable`）、取り込めない種類とその数（`unsupported`。個人情報など）、アーカイブしたアイテムの数（`archived`。1PUX のときだけ）を表にする
   - 保管庫ごとに、入れる先の serk の Vault か「取り込まない」を選んでもらう。選ばなかった保管庫は取り込まない。全部をまとめて取り込む既定は無い
   - 新しい Vault が必要なら、利用者の了承を得て構成別の作成コマンドを流し、`serk vault list --json` で `id` を確認する
4. 取り込む。保管庫ごとに `--map "<1Password の保管庫>=<serk の Vault の ID>"` を付ける。Vault は名前が重なることがあるので ID で指す。1Password の保管庫は名前で指し、同じ名前の保管庫が 2 つあれば一覧の `id` を使う。`--ref-map` には、所有者だけが読めるフォルダの、まだ無いファイルのパスを渡す。serk の設定のフォルダ（`SERK_HOME`。既定は `~/.config/serk`）には置けない。`対応表の出力先に、serk の設定のフォルダは使えません` で止まったら、何も取り込まれていないので、0 で作ったフォルダを指定して再実行する
   - `--map` は最後の `=` で左右に分け、それぞれの前後の空白を削る。左は一覧の `id` と比べ、合うものが無ければ `name` と比べる。どちらも 1 文字も違わずに同じときだけ合う（大文字と小文字を区別し、Unicode の正規化はしない）。一覧の `name` をそのまま写す
   - 取り込む前に、内部の用語やフラグ名を出さず、利用者に 1 回だけ聞く：「1Password で、サイトを開くときにログイン情報を出す URL の条件（同じサイト全体に出す、特定のページだけに絞る、など）を変えたことがありますか？分からなければ『分からない』で構いません」
     - 「変えていない（いいえ）」なら、エージェントが `--default-match domain` を付けて取り込む。URL ごとの条件が入っていない URL（`op` のすべての URL、1PUX の mode が無い・空・`default` の URL と、URL の一覧が無く `overview.url` だけの URL）が、自動入力の候補になる
     - 「変えたことがある（はい）」「分からない」なら付けない。そうした URL は、自動入力の候補にならない普通のテキストとして入る。このことを専門用語を避けて利用者に伝える（一部の URL だけ変えていた場合も分からないので、「はい」と同じ扱いにする）
     - 1PUX の URL は、mode が入っていればそちらを優先する（`default` 以外は text になる）
   - `--default-match` は `op` と 1PUX の両方で使え、`--list` とは一緒に使えない

```sh
serk import 1password --map "Private=<Vault の ID>" --map "Engineering=<Vault の ID>" \
  --ref-map ~/serk-import/op-refs.tsv --json
```

5. 結果の JSON を利用者に見せる。値は出ない
   - Vault ごとに、作った件数（`created`）、タイトルを変えたアイテム（`renamed`）、取り込めなかったアイテム（`skipped`）、注意（`warnings`）が並ぶ
   - 取り込んだタイトルがあるかは、`serk item list --vault <Vault の ID> --json` の `items` の `title` で確認する（フィールドの値は入らない）。一覧には前からあったアイテムも入るので、件数は取り込みの結果の `created` で伝える
   - `error` があるか、`unread`（中身を読めなかったアイテムの数）が 1 以上か、終了コードが 0 でなければ、途中までしか取り込めていない。原因を直して同じコマンドを再実行する（作ったアイテムはスキップする）。再実行するときは `--ref-map` に別のファイル名を渡す（対応表には、その回に作ったアイテムだけが載る。既にあるファイルを渡すと、何も書き込まずに止まる）
   - 「取り込めなかったアイテム」と「注意」を、4 の 7 と同じく 1 件ずつ利用者に確認する。1Password の添付ファイル、パスキー、アーカイブしたアイテム、ほかのアイテムへのリンクは移らない。ウェブサイトの URL は、照合方式がドメインでないもの（`op` から読んだ URL は、URL ごとの照合方式が無いので既定ではこれ）を、自動入力の候補にしない text のフィールドで入れる（4 で `--default-match domain` を付けたときは、候補になる url のフィールドで入る）。クレジットカードはカードの種類で取り込み、番号とセキュリティコードは hidden のフィールド（WebUI で伏せ字・［表示］・［コピー］）、有効期限は年と月に分かれる
   - 対応表の結果は `ref_map` に出る。`count`（載せた参照の数）、`ambiguous`（同じ `op://…` が 2 つ以上のアイテムを指すので載せなかった数）、`dropped`（ほかの理由で載せなかった参照の理由 `reason` と数 `count`）、`vault_ids`（`serk://` の参照に Vault の名前ではなく ID を使った Vault と理由。名前に空白や記号がある、同じ名前の Vault がある）、`ssh_plain`（SSH 鍵の、形式を指定しない `op://…` の参照も載せた数）。`dropped` と `vault_ids` があれば、件数と理由を利用者に伝える
   - `dropped` の主な理由：1PUX から読んだときに、保管庫・アイテム・セクション・フィールドの名前に 1Password の参照に書けない文字（英数字・空白・`-`・`_`・`.` 以外。`/` や日本語）があるか、名前の前後に空白がある。1Password ではそうした参照を ID で書くので、1PUX の名前からは作らない。`op` から読めば、`op` が返す参照（ID を含む）がそのまま載る
   - SSH 鍵は OpenSSH の形式で取り込む。対応表には `?ssh-format=openssh` の付いた参照と、付いていない参照の両方を載せる。付いていない参照で読んでいたアプリには、置き換えたあと OpenSSH の形式の鍵が渡る。`ssh_plain` が 1 以上なら、そのことを利用者に伝える
6. `.env` やテンプレートの `op://…` を `serk://…` に置き換える。書き換えは CLI が行い、エージェントはファイルを開かない
   1. 参照を書いたファイルを、名前だけで探す（中身は出さない）

   ```sh
   grep -rl --exclude-dir=node_modules --exclude-dir=.git 'op://' .
   ```

   2. `grep` でファイルが見つからなかった場合（`op://` を含む `.env` やテンプレートが無い）は、そのことを利用者に伝えてこの手順（6）をスキップし、7（片付け）へ進む。見つかった場合は、一覧を利用者に見せて書き換えるファイルを選んでもらう
   3. `--dry-run` で置き換える件数を見る。ファイルは書き換えない

   ```sh
   serk import rewrite-refs .env config.tpl --ref-map ~/serk-import/op-refs.tsv --dry-run --json
   ```

   `replaced` は置き換える件数です。`remaining_lines` は `op://` が残る行の番号です。`remaining_details` には行番号（`line`）、置き換え候補の参照（`references`）、残った理由（`reason`）が出ます。参照は保管庫、アイテム、フィールドなどの名前か ID です。

   ```json
   {"dry_run":true,"files":[{"error":null,"path":".env","remaining":1,"remaining_lines":[4],"remaining_details":[{"line":4,"references":["op://Private/Database/password"],"reason":"対応表に無い参照がある"}],"replaced":2,"written":false}],"remaining":1,"replaced":2}
   ```

   4. 件数と残る行の番号を利用者に見せる。置き換え候補が残った場合は 6 で対応を決める。実際の書き換えは、利用者の了承を得てから `--dry-run` を外して実行する。`written` が `true` のファイルを書き換えた
   5. CLI は `.env` の値と、テンプレートの `{{ op://… }}` の中で、対応表の左の列と完全に一致する参照を置き換える。大文字と小文字も区別する。`.env` は `serk run --env-file` と同じ規則で読むため、値の後ろにコメントがある行は理由を出して残す。`.env.tpl`・`.env.template`・`.env.example` は、`.env` ではなくテンプレートとして読み、`{{ op://… }}` も候補に出す
   6. エージェントはファイルを開かず、`remaining_details` の参照と `serk item list --vault <Vault の ID> --json` の候補を利用者に見せる。フィールドの名前は、必要に応じて フィールド名だけを表示する `serk item get <タイトル> --vault <Vault の ID> --field-names` で確認する。利用者が会話で選んだ置き換えを `--replace` で追加し、同じファイルと対応表でプレビューし直す。指定は参照ごとに繰り返せる。対応表が無い場合は `--dry-run --json` で候補を確認し、選んだ `--replace` だけで置き換えられる

      ```sh
      serk import rewrite-refs .env --ref-map ~/serk-import/op-refs.tsv \
        --replace 'op://Private/Database/password=serk://dev/Database/password' --dry-run --json
      ```

      値の後ろにコメントがある行など、置き換え候補が出ない場合は、ファイル名・行番号・理由を伝える。該当ファイルを使うコマンドの切り替えは保留する。

   7. 終了コードは、すべて置き換わったときだけ 0。`op://` が残っている、または書き換えられなかったファイルがあると 0 以外で、ファイルを処理できなかった理由は `error` に、残った参照の情報は `remaining_details` に出る。シンボリックリンクはリンク先のパスを渡す。ほかのユーザーのファイル、ハードリンクのあるファイル、所有者以外に権限のあるファイル（`0644` など。秘密の値が残っていることがあるため）は、`--dry-run` でも断る。権限のファイルは、利用者の了承を得て `chmod 600 <ファイル>` してから再実行する。権限は元のファイルのまま
   8. `op run --env-file` を `serk run --env-file` に、`op inject` を `serk inject` に替えるのは、そのファイルを `--dry-run` なしの `serk import rewrite-refs` に渡し、終了コードが 0 で、そのファイルの `error` が `null`、`remaining` が 0 になってから。書き換えられなかったファイルは、`op://` が残っていても `remaining` が 0 で出るので、`remaining` だけで判断しない。`op://…` が残ったまま替えると、`serk run` はその参照を文字のままアプリに渡し、`serk inject` は展開しない
   9. `serk inject` は `{{ }}` で囲んだ `serk://…` だけを展開する。囲まずに書いた参照は文字のまま出力に残る
7. 1PUX を使ったときは、4 の 8 と同じく、利用者の了承を得て書き出したファイルを削除する。移したあとに Windows 側（ダウンロードフォルダや同期フォルダ）の元ファイルが残っていれば、利用者に Windows で削除してもらい、ごみ箱も空にしてもらう（エージェントは了承を得た書き出しファイルだけを `rm` し、Windows 側の残りは利用者に頼む）。書き換えが済んだら、対応表も削除する

取り込むもの・取り込まないものの一覧は [移行で取り込むものと、決まり](../help/import.md) にあります。

## 4. Bitwarden・Vaultwarden から移す

1. 暗号化なしの書き出しを置く、所有者だけが読めるフォルダを作る

```sh
mkdir -p -m 700 ~/serk-import && chmod 700 ~/serk-import
```

2. 利用者が Bitwarden・Vaultwarden のウェブ保管庫かアプリで「保管庫をエクスポート」を開き、形式に「.json」を選んで保存する。「.json (Encrypted)」は取り込めない。アプリが本人確認を求めたら利用者が画面で応じ、保存先のパスをエージェントに伝える
   - エージェントは利用者の了承を得て、ファイルの中身を表示せずに `~/serk-import` へ移す。Windows のパスは `wslpath -u` で変換する。同名ファイルとの衝突を避けるため、`~/serk-import` に所有者だけがアクセスできる一時ディレクトリを `mktemp -d` で作り、その中に移してファイルの権限を `chmod 600` で設定する
   - エージェントのシェルですでに `bw` にサインインしてロックを解除している場合は、代わりに `(umask 077; bw export --format json --output ~/serk-import/)` で書き出せる。パスワードの入力を求められたら中止し、アプリからのエクスポートに戻る
3. エージェントがエクスポート先のファイルのパスを確認する（中身は開かない）
4. 利用者に、Bitwarden の設定の「既定の URI 一致検出」を「ドメイン」から変えたかを聞く。変えていなければ（ドメインのままなら）、次のコマンドに `--default-match domain` を付ける。変えていた・分からないときは付けない（URL は自動入力の候補にならない text のフィールドで入る）
5. 取り込む

```sh
serk import bitwarden <書き出したファイル> --vault <Vault>
```

6. 終了コードと出力を利用者に伝える。出力は件数と、アイテムの名前と理由だけで、値は出ません。終了コードが 0 でなければ（通信の失敗など）、途中までしか取り込めていません。書き出したファイルを残したまま原因を直し、同じコマンドを再実行する（取り込み済みのアイテムは同じタイトルなのでスキップされる）
   - `取り込みました: N 件`
   - `タイトルを変えたアイテム`：serk の参照に使えない文字を `-` に置き換えたもの
   - `取り込めなかったアイテム`：ID など。名前と理由
   - `注意`：マスターパスワードの再確認を付けていたアイテムなど
7. 「取り込めなかったアイテム」と「注意」があれば、1 件ずつ利用者に確認する。「注意」には、パスキーのように、アイテムは取り込んだが一部を移せなかったものが出る。パスキーでしかログインできないサイトは、元の保管庫を残すか、サイトで別のログインの手段を用意してから移す。Vault に同じタイトルのアイテムがあってスキップしたものは、値を比べずにスキップしているので、どちらを残すかを利用者が決める。ID など serk に無い種類は、利用者が別の場所に移すか、必要ないと決める。カードは取り込み、カード番号とセキュリティコードは hidden のフィールド（WebUI で伏せ字・［表示］・［コピー］）になる
8. 終了コードが 0 で、7 が済んでから、利用者の了承を得て、書き出したファイルを削除する（`rm <書き出したファイル>`）。暗号化されていないので残さない

同じファイルをもう一度実行しても、Vault に同じタイトルのアイテムがあれば作らないので、重複はできません。取り込むもの・取り込まないものの一覧は [移行で取り込むものと、決まり](../help/import.md) にあります。

## 5. `.env` から移す

0. 取り込む前に、参照の行が残っていないかを、中身を出さずに確認する

```sh
grep -c -e 'op://' -e 'serk://' <ファイル>     # 参照を含む行の数だけが出る（値は出ない）
serk import rewrite-refs <ファイル> --dry-run --json
```

   数が 0 で、`replaced` と `remaining` も両方 0 なら、参照は無い。そうでなければ、まず [3 の 6](#3-1password-から移す) の `rewrite-refs` を済ませる（`op://` が `serk://` に変わる）。`serk://` の行は書き換えても消えないので、そのファイルをそのまま 5 で取り込まない（参照の文字列が「値」としてアイテムに入り、`serk run` で解決されなくなる）。`serk import env` は参照行を見つけると、値を出さずに行番号と理由を出して止まる。参照行と平文行が混ざるファイルは、参照行の番号を確認し、`--skip-line` で外して平文の行だけを取り込む。参照のままアプリに渡したいなら、取り込まずに `serk run --env-file` で読む

```sh
grep -n -o -e 'op://' -e 'serk://' <ファイル> | cut -d: -f1 | sort -un
```

1. `.env` の場所を探す。中身は開かず、名前だけを見る

```sh
find . -maxdepth 3 -name '.env*' -not -path '*/node_modules/*'
```

2. 見つかったファイルと、それぞれを取り込むアイテムのタイトル（例：`app`、`app-production`）を利用者に確認する。タイトルには文字・数字・`-`・`_`・`.` だけを使う
3. 取り込む（1 つのファイルが、1 つのアイテムになる。変数ごとに hidden のフィールドを作る）

```sh
serk import env .env --vault <Vault> --title <タイトル>
```

   読み手（Next.js・Bun・Node.js）で解釈が割れる行が 1 つでもあると、行の番号と理由だけを出して、アイテムを作りません。行番号と理由を見せ、取り込みから除外してよいかを利用者に聞いてください。利用者が了承した元ファイルの行番号を、`--skip-line` で 1 行ずつ指定して再実行します。次のエラーが出た場合も、了承済みの指定を残し、追加で除外してよいかを確認します。

   ```sh
   serk import env .env --vault <Vault> --title <タイトル> --skip-line 4 --skip-line 7
   ```

   取り込みが成功すると、除外した行番号が出ます。複数行にわたる値の一部だけを除外すると CLI は停止します。読み手によって改行の位置が変わるファイルも停止します。行の範囲や除外後にアプリが動くかを利用者が判断できなければ、そのファイルの切り替えを保留してください

4. 値の代わりに参照を書いたファイル（例：`.env.serk`）を作る。変数の名前は、取り込み結果の「フィールド」か `serk item get <タイトル> --vault <Vault> --field-names` で確認する

```sh
# .env.serk（値は書かない。参照だけ）
DATABASE_URL=serk://dev/app/DATABASE_URL
API_TOKEN=serk://dev/app/API_TOKEN
```

5. 取り込んだ変数の名前（`--field-names` の「フィールド」）が、すべて `.env.serk` にあるかを照合する
6. 利用者の了承を得て、元の `.env` を Next.js や Bun が読まない、まだ無い名前に退避する。`.env.local`・`.env.development` など、アプリが読むほかの `.env` のファイルがあれば、そのファイルにしか無い変数や、環境ごとに上書きしている値があるかもしれない。ファイルごとに 3〜5 と同じように取り込み（タイトルは `app-local` など）、参照のファイルを作ってから退避し、そのファイルを使う環境でも動くことを確認する（変数の名前だけを見る：`grep -o '^[A-Za-z_][A-Za-z0-9_]*=' .env.local`）。親のシェルで同じ変数を `export` していないかも確認する。元のファイルが残っていると、`.env.serk` に変数が抜けていてもアプリがそちらから読むので、移行できたように見えてしまう

```sh
backup=".env.before-serk-$(date +%Y%m%d%H%M%S)"
test ! -e "$backup" && mv .env "$backup" && echo "$backup"
```

7. アプリを `serk run` で動かし、動くことを利用者と確認する

```sh
serk run --env-file .env.serk -- bun run dev
```

8. 確認が済むまでは、6 で退避したファイルを削除しない。済んだら、利用者の了承を得て、今回退避したファイルだけを削除する

## 6. 終わったら

```sh
serk vault list --json
serk item list --vault <Vault> --json
```

`serk vault list --json` は `{"vaults":[{"id":…,"name":…,"items":<件数>,"sensitive":…}]}`、`serk item list --json` は `{"items":[{"id":…,"vault_id":…,"vault":…,"title":…,"kind":…,"tags":[…],"deleted_at":null}]}` の形です。フィールドの値は入りません。一覧には前からあったアイテムも入るので、取り込んだ件数は `serk import` の結果の件数で伝え、一覧は取り込んだタイトルがあるかの確認に使います。そのうえで、WebUI で［同期］を押すと取り込んだアイテムが出ることを伝えます。

利用者が Chrome 拡張機能を使う場合は、旧マネージャーを削除・解約する前に、代表 3 件で次を確認してもらいます（確認できるまで、旧マネージャーのデータと書き出しファイルを削除しない）。

- Chrome 拡張機能がログインページで候補を出し、自動入力できる
- TOTP のコードが表示され、元のアプリと同じコードになる（`serk item get <アイテム> --vault <Vault> --otp` のコードとも比べられる）
