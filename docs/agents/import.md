# serk への移行（エージェント向けの手順）

利用者に「serk に移行して」「インポートして」と頼まれた AI エージェントが、上から順に進める手順です。手で進める人も、そのまま読めます。
WebUI の［インポート］からこの文書に来たときも、ここから始めます。

## 最初に守ること

[setup.md の「最初に守ること」](setup.md#最初に守ること) と同じです。特に次の 2 つを守ってください。

- 取り込み元のファイル（書き出したファイル、`.env`）の中身を読まない。パスを `serk import` に渡すだけにする
- 取り込み元のツールのパスワードを聞くコマンド（`bw export` など）は、利用者に自分の端末で流してもらう

## 1. 前提を確かめる

```sh
command -v serk && serk status
```

- `serk` が無い、ログインしていない → [setup.md](setup.md) から進める
- 解錠が切れている → 利用者に、自分の端末で `serk unlock` を流してもらう
- 利用者が WebUI の［インポート］から来たときは、1 行の指示にサーバの URL が入っています。`serk status` のサーバと違えば、利用者に確かめてから、そのサーバに `serk login` してもらいます

## 2. 聞くこと（この順に、1 つずつ）

1. **どこから移すか**：1Password、Bitwarden・Vaultwarden、`.env` のどれか（複数でもよい。1 つずつ進める）
2. **どの Vault に入れるか**：`serk vault list` の結果を見せて選んでもらう。新しく作るなら名前を聞き、`serk vault create <名前>` を流す

## 3. 1Password から移す

`serk import 1password` で取り込みます（今作っているところです。#169）。

```sh
serk import --help    # 1password が並んでいなければ、この版ではまだ使えない
```

並んでいなければ、利用者にそう伝えて止めます。使い方の細部は、#169 が入ったあとでこの節に書き足します。

## 4. Bitwarden・Vaultwarden から移す

1. 利用者に、暗号化なしの JSON で書き出してもらう。どちらかの方法で書き出す
   - Bitwarden のウェブ保管庫かデスクトップアプリの「保管庫をエクスポート」で、形式に「.json」を選ぶ（「.json (Encrypted)」は読めない）
   - Bitwarden CLI を使っているなら、利用者の端末で `bw export --format json --output <保存先>`（マスターパスワードを聞かれる）
2. 書き出したファイルのパスを聞く。WSL で、Windows の側に保存したときは `/mnt/c/...` の形に直す（`wslpath -u '<Windows のパス>'`）
3. 利用者に、Bitwarden の設定の「既定の URI 一致検出」を「ドメイン」から変えたかを聞く。変えていたら、次のコマンドに `--default-match other` を付ける
4. 取り込む

```sh
serk import bitwarden <書き出したファイル> --vault <Vault>
```

5. 出力を利用者に伝える。出力は件数と、アイテムの名前と理由だけで、値は出ません
   - `取り込みました: N 件`
   - `タイトルを変えたアイテム`：serk の参照に使えない文字を `-` に置き換えたもの
   - `取り込めなかったアイテム`：カード、ID など。名前と理由
   - `注意`：マスターパスワードの再確認を付けていたアイテムなど
6. 利用者の了承を得てから、書き出したファイルを削除する（`rm <書き出したファイル>`）。暗号化されていないので残さない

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

4. アプリが serk から値を受け取るように変える。値の代わりに参照を書いたファイル（例：`.env.serk`）を作る。変数の名前は `serk item get <タイトル> --vault <Vault>` で確かめる（`--reveal` を付けなければ値は出ません）

```sh
# .env.serk（値は書かない。参照だけ）
DATABASE_URL=serk://dev/app/DATABASE_URL
API_TOKEN=serk://dev/app/API_TOKEN
```

```sh
serk run --env-file .env.serk -- bun run dev
```

5. アプリが動くことを利用者と確かめてから、元の `.env` を Next.js や Bun が読まない名前に変える（`mv .env .env.bak`）。削除は、利用者が確かめたあとにする

## 6. 終わったら

```sh
serk vault list
serk item list --vault <Vault>
```

取り込んだ件数を利用者に伝え、WebUI で［同期］を押すと取り込んだアイテムが出ることを伝えます。
