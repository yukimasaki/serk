# serk への移行（エージェント向けの手順）

利用者に「serk に移行して」「インポートして」と頼まれた AI エージェントが、上から順に進める手順です。手で進める人も、そのまま読めます。
WebUI の［インポート］からこの文書に来たときも、ここから始めます。

## 最初に守ること

[setup.md の「最初に守ること」](setup.md#最初に守ること) と同じです。特に次の 2 つを守ってください。

- 取り込み元のファイル（書き出したファイル、`.env`）の中身を読まない。パスを `serk import` に渡すだけにする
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
2. **どの Vault に入れるか**：`serk vault list --json` の `vaults` の `name`（と `sensitive` が `true` なら高機密であること）を見せて選んでもらう。`name` が `null` の Vault は名前を読めていないので、`serk unlock` のあとに流し直す。新しく作るなら名前を聞き、`serk vault create <名前>` を流す

## 3. 1Password から移す

`serk import 1password` で取り込みます。保管庫の一覧を見せて、取り込む保管庫と入れる先の Vault を利用者に選んでもらい、選んだものだけを取り込みます。何をどう変えるかは CLI が決めるので、エージェントは一覧を見せ、コマンドを流し、結果を伝えます。

流す順は次のとおりです。

```sh
serk vault list --json                                   # 1. serk の Vault（入れる先）
serk import 1password --list --json                      # 2. 1Password の保管庫（値は読まない）
# 3. 利用者に、取り込む保管庫と入れる先の Vault を選んでもらう
serk import 1password --map "<保管庫>=<Vault の ID>" \
  --ref-map ~/serk-import/op-refs.tsv --json             # 4. 選んだ保管庫だけを取り込む（保管庫ごとに --map を繰り返す）
# 5. 結果を見せる　6. op:// を serk:// に置き換える
```

0. 読み元を決め、対応表を置く所有者だけが読めるフォルダを作る（`op` から読むときも作る）

```sh
mkdir -p -m 700 ~/serk-import && chmod 700 ~/serk-import
```

   - 利用者の端末で `op` にサインインしているなら（`op vault list` が通るなら）、`op` から直接読む。書き出しのファイルを作らずに済む。WSL で Windows の `op.exe` だけを入れていても、serk が `op.exe` を呼ぶ
   - `op` を使っていなければ、1Password の「データをエクスポート」で 1PUX（`.1pux`）を書き出してもらい、Bitwarden と同じく `~/serk-import` に置く（下の 4 の 2 と同じ扱い。暗号化されていない）。このときは、下のコマンドの `1password` のあとに `~/serk-import/<ファイル>.1pux` を付ける
1. serk の Vault を確かめる。`{"vaults":[{"id":…,"name":…,"items":<件数>,"sensitive":…}]}` の形で出る。`name` が `null` の Vault は名前を読めていないので、`serk unlock` のあとに流し直す

```sh
serk vault list --json
```

2. 1Password の保管庫の一覧を出す。値は読まない（`op` では `op item list` だけを呼ぶ）

```sh
serk import 1password --list --json                              # op から
serk import 1password ~/serk-import/<ファイル>.1pux --list --json    # 1PUX から
```

   `op` が見つからない、サインインしていないときは、何をすればよいかが出て止まるので、そのまま利用者に伝える

3. 2 つの一覧を利用者に見せ、選んでもらう
   - 1Password の保管庫は、名前（`name`）、アイテム数（`items`）、取り込める数（`importable`）、取り込めない種類とその数（`unsupported`。クレジットカード・個人情報など）、アーカイブしたアイテムの数（`archived`。1PUX のときだけ）を表にする
   - 保管庫ごとに、入れる先の serk の Vault か「取り込まない」を選んでもらう。選ばなかった保管庫は取り込まない。全部をまとめて取り込む既定は無い
   - 新しい Vault が要るなら、利用者の了承を得て `serk vault create <名前>` を流し、`serk vault list --json` で `id` を確かめる
4. 取り込む。保管庫ごとに `--map "<1Password の保管庫>=<serk の Vault の ID>"` を付ける。Vault は名前が重なることがあるので ID で指す。1Password の保管庫は名前で指し、同じ名前の保管庫が 2 つあれば一覧の `id` を使う。`--ref-map` には、所有者だけが読めるフォルダの、まだ無いファイルのパスを渡す

```sh
serk import 1password --map "Private=<Vault の ID>" --map "Engineering=<Vault の ID>" \
  --ref-map ~/serk-import/op-refs.tsv --json
```

5. 結果の JSON を利用者に見せる。値は出ない
   - Vault ごとに、作った件数（`created`）、タイトルを変えたアイテム（`renamed`）、取り込めなかったアイテム（`skipped`）、注意（`warnings`）が並ぶ
   - 取り込んだタイトルがあるかは、`serk item list --vault <Vault の ID> --json` の `items` の `title` で確かめる（フィールドの値は入らない）。一覧には前からあったアイテムも入るので、件数は取り込みの結果の `created` で伝える
   - `error` があるか、`unread`（中身を読めなかったアイテムの数）が 1 以上か、終了コードが 0 でなければ、途中までしか取り込めていない。原因を直して同じコマンドを流し直す（作ったアイテムは飛ばす）。流し直すときは `--ref-map` に別のファイル名を渡す（対応表には、その回に作ったアイテムだけが載る。既にあるファイルを渡すと、何も書き込まずに止まる）
   - 「取り込めなかったアイテム」と「注意」を、4 の 7 と同じく 1 件ずつ利用者に確かめる。1Password の添付ファイル、パスキー、アーカイブしたアイテム、ほかのアイテムへのリンクは移らない。`op` から読んだウェブサイトの URL は、自動入力の候補にしない text のフィールドで入る
6. `.env` やテンプレートの `op://…` を `serk://…` に置き換える
   - 対応表（`--ref-map` のファイル。1 行に `op://…` と `serk://…` をタブ区切りで 1 組）を見て、置き換える箇所を利用者に見せ、了承を得てから書き換える
   - 対応表に無い参照は置き換えずに利用者に伝える。保管庫やアイテムを ID で書いていた参照、同じ `op://…` が 2 つ以上のアイテムを指す参照（結果の `ref_map.ambiguous`）が当たる。`--list` の `id` と照らして、どのアイテムかを利用者に確かめる
   - `op run --env-file` を `serk run --env-file` に、`op inject` を `serk inject` に替えるのは、そのファイルの `op://…` がすべて `serk://…` に置き換わってから。確かめるときは、行を出さずに終了コードだけを見る（`grep -q 'op://' <ファイル>; echo $?` が 1 なら残っていない、0 なら残っている、2 なら読めない）。値と参照が同じ行にあることがあるので、`grep -n` のように行を出すコマンドは使わない。`op://…` が残ったまま替えると、`serk run` はその参照を文字のままアプリに渡し、`serk inject` は展開しない
   - `serk inject` のテンプレートでは、参照を `{{ serk://… }}` の形にする。`serk inject` は `{{ }}` で囲んだ `serk://…` だけを展開するので、囲まずに書いた参照は文字のまま出力に残る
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
