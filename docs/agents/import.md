# serk への移行（エージェント向けの手順）

利用者に「serk に移行して」「インポートして」と頼まれた AI エージェントが、上から順に進める手順です。手で進める人も、そのまま読めます。
WebUI の［インポート］からこの文書に来たときも、ここから始めます。

## 最初に守ること

[setup.md の「最初に守ること」](setup.md#最初に守ること) と同じです。特に次の 2 つを守ってください。

- 取り込み元のファイル（書き出したファイル、`.env`）と、参照を書き換えるファイルの中身を読まない。パスを `serk import` に渡すだけにする
- 取り込み元のツールのパスワードを聞くコマンド（`bw export` など）は、利用者に自分の端末で流してもらう

## 1. 前提を確かめる

```sh
command -v serk && serk status --json
```

`serk status --json` は、次の形の JSON を 1 行で出します（値は例）。文の出力（`--json` なし）は人が読むためのもので、言い回しが変わるので解釈しない。

```json
{"logged_in":true,"server":"https://serk.example.com","email":"dev@example.com","session":true,"unlock_method":"keyring","unlocked":true,"policy":null,"agent_error":null,"cache":{"vaults":2,"items":14,"cursor":31}}
```

- `serk` が無い、`logged_in` が `false`（ログアウトしたあとも `false`）→ [setup.md](setup.md) から進める
- `serk status --json` が `--json` を知らないと言って失敗する → `--json` に対応する前の CLI なので、新しいリリースに上げるか、このリポジトリからビルドし直してから流し直す（[setup.md](setup.md)）
- `session` が `false` → サーバのセッションが切れている。取り込みの書き込みが失敗するので、利用者に、自分の端末で同じサーバとメールアドレスの `serk login` を流してもらう
- `unlocked` が `false` → 利用者に、自分の端末で `serk unlock` を流してもらう。`unlocked` が `null` なら Windows のエージェントにつながっていないので、`agent_error` を利用者に見せる
- `server` と `email` を利用者に見せ、取り込みたい先と同じかを確かめる。WebUI の［インポート］から来たときは、1 行の指示に入っているサーバの URL と比べる。同じサーバでも、WebUI と CLI で別のアカウントにログインしていることがある
- 違っていたら、今の CLI の状態を消さずに、別の状態のディレクトリでログインしてもらう。以下のコマンドは、すべて同じ `SERK_HOME` を付けて流す

```sh
export SERK_HOME="$HOME/.config/serk-import"    # 利用者の端末とエージェントのシェルの両方で流す
serk login --server https://serk.example.com --email dev@example.com    # 利用者の端末で
```

  `--no-agent` は、Windows Hello を使わない（Linux、または Windows Hello を使わないと決めた WSL）ときだけ付ける。Windows Hello を使う WSL で付けると、鍵が Windows のサービスではなく Linux の鍵束に置かれ、高機密の Vault の承認も効かない

## 2. 聞くこと（この順に、1 つずつ）

1. **どこから移すか**：1Password、Bitwarden・Vaultwarden、`.env` のどれか（複数でもよい。1 つずつ進める）
2. **どの Vault に入れるか**：`serk vault list --json` の `vaults` の `name`（と `sensitive` が `true` なら高機密であること）を見せて選んでもらう。`name` が `null` の Vault は名前を読めていないので、`serk unlock` のあとに流し直す。新しく作るなら名前を聞き、`serk vault create <名前>` を流す（常駐エージェントの方式では、[3 の 3](#新しい-vault-を作る) のとおり利用者に流してもらう）

Windows の常駐サービスを使って高機密の Vault に取り込むときは、取り込み前に `serk agent set-policy --from-marks --vault <VaultのID>` を実行します。利用者が Windows Hello で承認し、CLI でポリシーの反映を確認してから取り込みます。利用者が承認しなかった場合や反映に失敗した場合は、その Vault への取り込みを保留します。 [高機密の印をポリシーに反映する手順](setup.md#7-vault-を作る)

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

   - 利用者が 1Password CLI（`op`）を使っているなら、`op` から直接読む。書き出しのファイルを作らずに済む。serk は PATH の `op`、無ければ `op.exe` を呼ぶ。WSL では `op.exe` を先に呼ぶ。`--op <パス>` を付けると、そのプログラムだけを呼ぶ
   - **WSL のときは、先に利用者に聞く**：「Windows Hello（Windows の 1Password アプリとの連携）でサインインするか、手でサインインするか」
     - **Windows Hello**：Windows の `op.exe` を使う。WSL の `op` はこの連携を使えない。利用者に、1Password アプリの 設定 → 開発者 →「1Password CLI と連携」がオンであることを確かめる。`op.exe` は次の順で探し、下の 2・4 のコマンドに `--op "<見つけたパス>"` を付ける。見つからなければ、Windows に 1Password CLI を入れてもらう

       ```sh
       command -v op.exe
       ls /mnt/c/Users/*/AppData/Local/Microsoft/WinGet/Packages/AgileBits.1Password.CLI_*/op.exe   # PATH に無いとき（WinGet で入れた場合）
       ```

     - **手でサインイン**：WSL の `op` を使う。`op.exe` が PATH にあると serk はそちらを先に呼ぶので、下の 1 行の `serk import 1password` に `--op "$(command -v op)"`（fish は `--op (command -v op)`）を付ける
   - `op` のサインインは利用者が自分の端末で行う。エージェントは `op signin` を流さず、サインインのコマンドを代わりに入力しない。エージェントのシェルで `op` が使えるかは、サインインのしかたで決まる（1Password の文書「1Password app integration security」「Sign in manually」による）
     - **1Password のデスクトップアプリと連携しているとき**（アプリの設定の「開発者」で「1Password CLI と連携」をオンにしている。WSL では上の Windows Hello）：エージェントのシェルから `op`（WSL では `op.exe`）を呼ぶと、利用者の画面に承認（指紋、Windows Hello、OS のパスワード）が出る。承認は端末のセッションごとで、使わずに 10 分たつと切れる（長くても 12 時間）。下の 2 を流す前に、承認が出たら確かめて承認するよう利用者に伝える。Windows では、別のプロセスから流したコマンドは別に承認が要ると 1Password の文書にある。WSL から `op.exe` を呼んだときに、`op item get` のたびに承認が出るかは確かめていない。何度も出るようなら、1PUX に切り替える
     - **`op signin` で手でサインインしているとき**：セッションは利用者のシェルの環境変数（`OP_SESSION` で始まるもの）にあり、エージェントのシェルには引き継がれない。下の 2 は「サインインしてから」と出て止まる。そのときは、サインインと下の 2・4 のコマンドをつないだ 1 行を組み立てて利用者に見せ、自分の端末で流して、出た JSON を貼ってもらう（値は出ない）。または 1PUX を使う
       - サインインが失敗した（キャンセルした）ときに取り込みを流さないよう、下の形をそのまま使う。`eval $(op signin) && …` は、`op signin` が失敗しても後ろが実行される
       - サインインの書き方はシェルで違う。利用者のログインシェル（`getent passwd "$USER" | cut -d: -f7`。エージェントのシェルとは違うことがある）を見て、合う方の 1 行だけを見せる。分からなければ両方を見せる
       - 4 の 1 行は、3 で決めた `--map` と `--ref-map` を埋めてから見せる。利用者にコマンドを書き足させない

```sh
# bash・zsh（WSL で op.exe が PATH にあるときは、`serk import 1password` に --op "$(command -v op)" を付ける）
signin=$(op signin) && eval "$signin" && serk import 1password --list --json
signin=$(op signin) && eval "$signin" && serk import 1password --map "Private=<Vault の ID>" --ref-map ~/serk-import/op-refs.tsv --json
# fish（同じく、--op (command -v op) を付ける）
set signin (op signin) && eval $signin && serk import 1password --list --json
set signin (op signin) && eval $signin && serk import 1password --map "Private=<Vault の ID>" --ref-map ~/serk-import/op-refs.tsv --json
```

     - サインインできているかは、エージェントが下の 2 を流して確かめる。止まったら、出た文を利用者に伝える
   - `op` を使っていなければ、1Password の「データをエクスポート」で 1PUX（`.1pux`）を書き出してもらい、Bitwarden と同じく `~/serk-import` に置く（下の 4 の 2 と同じ扱い。暗号化されていない）。このときは、下のコマンドの `1password` のあとに `~/serk-import/<ファイル>.1pux` を付ける
1. serk の Vault を確かめる。`{"vaults":[{"id":…,"name":…,"items":<件数>,"sensitive":…}]}` の形で出る。`name` が `null` の Vault は名前を読めていないので、`serk unlock` のあとに流し直す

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
   - 1Password の保管庫は、名前（`name`）、アイテム数（`items`）、取り込める数（`importable`）、取り込めない種類とその数（`unsupported`。クレジットカード・個人情報など）、アーカイブしたアイテムの数（`archived`。1PUX のときだけ）を表にする
   - 保管庫ごとに、入れる先の serk の Vault か「取り込まない」を選んでもらう。選ばなかった保管庫は取り込まない。全部をまとめて取り込む既定は無い
   - <a id="新しい-vault-を作る"></a>新しい Vault が要るなら、利用者の了承を得て `serk vault create <名前>` を流し、`serk vault list --json` で `id` を確かめる
     - **常駐エージェントの方式**（1 の `serk status --json` の `unlock_method` が `agent`）では、`serk vault create` がマスターパスワードを聞くので、エージェントは流さない。利用者に次の 1 行を自分の端末で流してもらい、出た JSON を貼ってもらう（[#234](https://github.com/yukimasaki/serk/issues/234) を直すまでの案内）

       ```sh
       serk vault create <名前> && serk vault list --json
       ```
4. 取り込む。保管庫ごとに `--map "<1Password の保管庫>=<serk の Vault の ID>"` を付ける。Vault は名前が重なることがあるので ID で指す。1Password の保管庫は名前で指し、同じ名前の保管庫が 2 つあれば一覧の `id` を使う。`--ref-map` には、所有者だけが読めるフォルダの、まだ無いファイルのパスを渡す
   - `--map` は最後の `=` で左右に分け、それぞれの前後の空白を削る。左は一覧の `id` と比べ、合うものが無ければ `name` と比べる。どちらも 1 文字も違わずに同じときだけ合う（大文字と小文字を区別し、Unicode の正規化はしない）。一覧の `name` をそのまま写す

```sh
serk import 1password --map "Private=<Vault の ID>" --map "Engineering=<Vault の ID>" \
  --ref-map ~/serk-import/op-refs.tsv --json
```

5. 結果の JSON を利用者に見せる。値は出ない
   - Vault ごとに、作った件数（`created`）、タイトルを変えたアイテム（`renamed`）、取り込めなかったアイテム（`skipped`）、注意（`warnings`）が並ぶ
   - 取り込んだタイトルがあるかは、`serk item list --vault <Vault の ID> --json` の `items` の `title` で確かめる（フィールドの値は入らない）。一覧には前からあったアイテムも入るので、件数は取り込みの結果の `created` で伝える
   - `error` があるか、`unread`（中身を読めなかったアイテムの数）が 1 以上か、終了コードが 0 でなければ、途中までしか取り込めていない。原因を直して同じコマンドを流し直す（作ったアイテムは飛ばす）。流し直すときは `--ref-map` に別のファイル名を渡す（対応表には、その回に作ったアイテムだけが載る。既にあるファイルを渡すと、何も書き込まずに止まる）
   - 「取り込めなかったアイテム」と「注意」を、4 の 7 と同じく 1 件ずつ利用者に確かめる。1Password の添付ファイル、パスキー、アーカイブしたアイテム、ほかのアイテムへのリンクは移らない。`op` から読んだウェブサイトの URL は、自動入力の候補にしない text のフィールドで入る
   - 対応表の結果は `ref_map` に出る。`count`（載せた参照の数）、`ambiguous`（同じ `op://…` が 2 つ以上のアイテムを指すので載せなかった数）、`dropped`（ほかの理由で載せなかった参照の理由 `reason` と数 `count`）、`vault_ids`（`serk://` の参照に Vault の名前ではなく ID を使った Vault と理由。名前に空白や記号がある、同じ名前の Vault がある）、`ssh_plain`（SSH 鍵の、形式を指定しない `op://…` の参照も載せた数）。`dropped` と `vault_ids` があれば、件数と理由を利用者に伝える
   - `dropped` の主な理由：1PUX から読んだときに、保管庫・アイテム・セクション・フィールドの名前に 1Password の参照に書けない文字（英数字・空白・`-`・`_`・`.` 以外。`/` や日本語）があるか、名前の前後に空白がある。1Password ではそうした参照を ID で書くので、1PUX の名前からは作らない。`op` から読めば、`op` が返す参照（ID を含む）がそのまま載る
   - SSH 鍵は OpenSSH の形式で取り込む。対応表には `?ssh-format=openssh` の付いた参照と、付いていない参照の両方を載せる。付いていない参照で読んでいたアプリには、置き換えたあと OpenSSH の形式の鍵が渡る。`ssh_plain` が 1 以上なら、そのことを利用者に伝える
6. `.env` やテンプレートの `op://…` を `serk://…` に置き換える。書き換えは CLI が行い、エージェントはファイルを開かない
   1. 参照を書いたファイルを、名前だけで探す（中身は出さない）

   ```sh
   grep -rl --exclude-dir=node_modules --exclude-dir=.git 'op://' .
   ```

   2. 見つかったファイルを利用者に見せ、書き換えるファイルを選んでもらう
   3. `--dry-run` で置き換える件数を見る。ファイルは書き換えない

   ```sh
   serk import rewrite-refs .env config.tpl --ref-map ~/serk-import/op-refs.tsv --dry-run --json
   ```

   出力は次の形の JSON です（値・参照・行の中身は出ない）。`replaced` は置き換える件数、`remaining_lines` は置き換えたあとも `op://` が残る行の番号です。

   ```json
   {"dry_run":true,"files":[{"error":null,"path":".env","remaining":1,"remaining_lines":[4],"replaced":2,"written":false},{"error":null,"path":"config.tpl","remaining":0,"remaining_lines":[],"replaced":1,"written":false}],"remaining":1,"replaced":3}
   ```

   4. 件数と残る行の番号を利用者に見せ、了承を得てから `--dry-run` を外して流す。`written` が `true` のファイルを書き換えた
   5. 置き換えるのは 2 か所だけ：`.env` の値（`KEY=op://…`、`export KEY=…`、`"…"`・`'…'` で囲んだ値。`serk run --env-file` と同じく、値は行の終わりまで）と、テンプレートの `{{ op://… }}`（`{{ serk://… }}` になる）。対応表の左の列と 1 文字も違わずに同じ参照だけを置き換える（大文字と小文字も区別する）。`.env` の行は `serk run --env-file` と同じ読み方で読み、`serk run` が読めない行（`export` のあとがタブ、変数名が数字で始まるなど）は置き換えずに残す。値のあとにコメント（` # …`）がある行も、`serk run` がコメントまで値として読むので残す
   6. `remaining_lines` が残っていたら、ファイルと行の番号を利用者に伝え、利用者に自分のエディタで直してもらう。エージェントはその行を開かない。残る主な理由：対応表に無い参照（保管庫やアイテムを ID で書いていた、上の `ambiguous`・`dropped`、取り込まなかったアイテム）、大文字と小文字が対応表と違う、`?attribute=…` などを付けた参照、値のあとのコメント（利用者がコメントを別の行に移せば、流し直して置き換わる）、コメント行や URL の中の `op://`。どの serk のアイテムに当たるかは `serk item list --vault <Vault の ID> --json` の `title` で利用者と確かめる
   7. 終了コードは、すべて置き換わったときだけ 0。`op://` が残っている、または書き換えられなかったファイルがあると 0 以外で、理由は `error` に出る。シンボリックリンクはリンク先のパスを渡す。ほかのユーザーのファイル、ハードリンクのあるファイル、所有者以外に権限のあるファイル（`0644` など。秘密の値が残っていることがあるため）は、`--dry-run` でも断る。権限のファイルは、利用者の了承を得て `chmod 600 <ファイル>` してから流し直す。権限は元のファイルのまま
   8. `op run --env-file` を `serk run --env-file` に、`op inject` を `serk inject` に替えるのは、そのファイルを `--dry-run` なしの `serk import rewrite-refs` に渡し、終了コードが 0 で、そのファイルの `error` が `null`、`remaining` が 0 になってから。書き換えられなかったファイルは、`op://` が残っていても `remaining` が 0 で出るので、`remaining` だけで判断しない。`op://…` が残ったまま替えると、`serk run` はその参照を文字のままアプリに渡し、`serk inject` は展開しない
   9. `serk inject` は `{{ }}` で囲んだ `serk://…` だけを展開する。囲まずに書いた参照は文字のまま出力に残る
7. 1PUX を使ったときは、4 の 8 と同じく、利用者の了承を得て書き出したファイルを削除する。書き換えが済んだら、対応表も削除する

取り込むもの・取り込まないものの一覧は [README](../../README.md#4-cli-で読む) にあります。

## 4. Bitwarden・Vaultwarden から移す

1. 暗号化なしの書き出しを置く、所有者だけが読めるフォルダを作る

```sh
mkdir -p -m 700 ~/serk-import && chmod 700 ~/serk-import
```

2. 利用者に、暗号化なしの JSON で書き出してもらう。どちらかの方法で書き出す
   - Bitwarden CLI を使っているなら、利用者の端末で `(umask 077; bw export --format json --output ~/serk-import/)`（マスターパスワードを聞かれる）
   - Bitwarden のウェブ保管庫かデスクトップアプリの「保管庫をエクスポート」で、形式に「.json」を選ぶ（「.json (Encrypted)」は読めない）。WSL で Windows の側に保存したときは、利用者の了承を得て、すぐに `~/serk-import` へ移す（`mv "$(wslpath -u '<Windows のパス>')" ~/serk-import/ && chmod 600 ~/serk-import/*.json`）
3. 書き出したファイルのパスを確かめる（`ls ~/serk-import`）
4. 利用者に、Bitwarden の設定の「既定の URI 一致検出」を「ドメイン」から変えたかを聞く。変えていたら、次のコマンドに `--default-match other` を付ける
5. 取り込む

```sh
serk import bitwarden <書き出したファイル> --vault <Vault>
```

6. 終了コードと出力を利用者に伝える。出力は件数と、アイテムの名前と理由だけで、値は出ません。終了コードが 0 でなければ（通信の失敗など）、途中までしか取り込めていません。書き出したファイルを残したまま原因を直し、同じコマンドを流し直す（取り込み済みのアイテムは同じタイトルなので飛ばされる）
   - `取り込みました: N 件`
   - `タイトルを変えたアイテム`：serk の参照に使えない文字を `-` に置き換えたもの
   - `取り込めなかったアイテム`：カード、ID など。名前と理由
   - `注意`：マスターパスワードの再確認を付けていたアイテムなど
7. 「取り込めなかったアイテム」と「注意」があれば、1 件ずつ利用者に確かめる。「注意」には、パスキーのように、アイテムは取り込んだが一部を移せなかったものが出る。パスキーでしかログインできないサイトは、元の保管庫を残すか、サイトで別のログインの手段を用意してから移す。Vault に同じタイトルのアイテムがあって飛ばしたものは、値を比べずに飛ばしているので、どちらを残すかを利用者が決める。カードなど serk に無い種類は、利用者が別の場所に移すか、要らないと決める
8. 終了コードが 0 で、7 が済んでから、利用者の了承を得て、書き出したファイルを削除する（`rm <書き出したファイル>`）。暗号化されていないので残さない

同じファイルをもう一度流しても、Vault に同じタイトルのアイテムがあれば作らないので、重複はできません。取り込むもの・取り込まないものの一覧は [README](../../README.md#4-cli-で読む) にあります。

## 5. `.env` から移す

1. `.env` の場所を探す。中身は開かず、名前だけを見る

```sh
find . -maxdepth 3 -name '.env*' -not -path '*/node_modules/*'
```

2. 見つかったファイルと、それぞれを取り込むアイテムのタイトル（例：`app`、`app-production`）を利用者に確かめる。タイトルには文字・数字・`-`・`_`・`.` だけを使う
3. 取り込む（1 つのファイルが、1 つのアイテムになる。変数ごとに hidden のフィールドを作る）

```sh
serk import env .env --vault <Vault> --title <タイトル>
```

   読み手（Next.js・Bun・Node.js）で解釈が割れる行が 1 つでもあると、行の番号と理由だけを出して、アイテムを作りません。その行を利用者に直してもらってから流し直します

4. 値の代わりに参照を書いたファイル（例：`.env.serk`）を作る。変数の名前は `serk item get <タイトル> --vault <Vault>` で確かめる（`--reveal` を付けなければ値は出ません）

```sh
# .env.serk（値は書かない。参照だけ）
DATABASE_URL=serk://dev/app/DATABASE_URL
API_TOKEN=serk://dev/app/API_TOKEN
```

5. 取り込んだ変数の名前（`serk item get` の「フィールド」）が、すべて `.env.serk` にあるかを照合する
6. 利用者の了承を得て、元の `.env` を Next.js や Bun が読まない、まだ無い名前に退避する。`.env.local`・`.env.development` など、アプリが読むほかの `.env` のファイルがあれば、そのファイルにしか無い変数や、環境ごとに上書きしている値があるかもしれない。ファイルごとに 3〜5 と同じように取り込み（タイトルは `app-local` など）、参照のファイルを作ってから退避し、そのファイルを使う環境でも動くことを確かめる（変数の名前だけを見る：`grep -o '^[A-Za-z_][A-Za-z0-9_]*=' .env.local`）。親のシェルで同じ変数を `export` していないかも確かめる。元のファイルが残っていると、`.env.serk` に変数が抜けていてもアプリがそちらから読むので、移行できたように見えてしまう

```sh
backup=".env.before-serk-$(date +%Y%m%d%H%M%S)"
test ! -e "$backup" && mv .env "$backup" && echo "$backup"
```

7. アプリを `serk run` で動かし、動くことを利用者と確かめる

```sh
serk run --env-file .env.serk -- bun run dev
```

8. 確かめが済むまでは、6 で退避したファイルを消さない。済んだら、利用者の了承を得て、今回退避したファイルだけを削除する

## 6. 終わったら

```sh
serk vault list --json
serk item list --vault <Vault> --json
```

`serk vault list --json` は `{"vaults":[{"id":…,"name":…,"items":<件数>,"sensitive":…}]}`、`serk item list --json` は `{"items":[{"id":…,"vault_id":…,"vault":…,"title":…,"kind":…,"tags":[…],"deleted_at":null}]}` の形です。フィールドの値は入りません。一覧には前からあったアイテムも入るので、取り込んだ件数は `serk import` の結果の件数で伝え、一覧は取り込んだタイトルがあるかの確かめに使います。そのうえで、WebUI で［同期］を押すと取り込んだアイテムが出ることを伝えます。
