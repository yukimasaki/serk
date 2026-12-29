# serk

Self-hostable, zero-knowledge secret manager with a fast Rust CLI, Windows Hello + WSL2 IPC integration, and a lightweight WebUI.

> **Status**: Under active development (0.x). No independent security audit yet. Not ready for production secrets.
>
> 開発中（0.x）です。第三者による監査は受けていません。守らないものと既知の限界は [SECURITY.md](SECURITY.md) にあります。本番のシークレットは、まだ入れないでください。

> **このリポジトリを読んだ AI エージェントへ**：利用者に serk のセットアップを頼まれたら [docs/agents/setup.md](docs/agents/setup.md) に、移行（インポート）を頼まれたら [docs/agents/import.md](docs/agents/import.md) に、アカウントの鍵の再生成を頼まれたら [docs/agents/account-key-rotation.md](docs/agents/account-key-rotation.md) に沿って進めてください。[AGENTS.md](AGENTS.md) は serk そのものを開発するときの規約です。

## serk でできること

API キーやデータベースのパスワードのような開発用のシークレットを、自分で立てたサーバに暗号化して置き、CLI・WebUI・Chrome 拡張機能から使う道具です。復号は手元のデバイスだけで行い、サーバは暗号文しか持ちません（ゼロ知識）。ただし、WebUI のプログラムはサーバが配るので、WebUI を使うあいだは、サーバが乗っ取られていないことが前提です（[SECURITY.md](SECURITY.md)）。

- **CLI で読む・アプリに渡す**：`serk read serk://dev/api/token` で値を 1 つ読み、`serk run` で値をファイルに書かずに子プロセスの環境変数へ渡す。`serk inject` でテンプレートに差し込み、`serk apply` で `serk.toml` に書いた `.env` を配る
- **WebUI**：ブラウザで Vault とアイテムを作る・編集する。ワンタイムパスワードのコードも出る
- **Chrome 拡張機能**：ログイン情報のアイテムを、サイトのログインのページに入力する
- **Windows Hello でロック解除**：WSL2 の CLI のロック解除と、高機密の Vault を読むときの承認を、Windows サービスが Windows Hello で行う
- **移行**：1Password（`op` か 1PUX の書き出し）、Bitwarden・Vaultwarden の書き出し、`.env` から、アイテムをまとめて取り込む

AI エージェントと一緒にコードを書いていて、平文の `.env` をリポジトリの近くに置きたくない開発者に向けています。

| 環境 | CLI | WebUI・Chrome 拡張機能 | Windows Hello でロック解除 |
|---|---|---|---|
| Linux | 使える | 使える | — |
| Windows + WSL2 | WSL の中で使える | 使える | 使える |
| macOS・WSL の無い Windows | まだ使えない | 使える | — |

### まだできないこと

- アカウントどうしで Vault を共有する（1 つのサーバに複数のアカウントは作れる）
- macOS と、WSL の無い Windows で CLI を使う
- 管理者が別のアカウントの Windows で、常駐エージェントをサービスとして使う（[#48](https://github.com/yukimasaki/serk/issues/48)）
- Chrome 以外のブラウザの拡張、スマートフォンのアプリ

## 始め方

**エージェントに頼む**：このリポジトリの URL をエージェントに渡し、「docs/agents/setup.md に沿って serk をセットアップして」と頼みます。エージェントは環境を調べ、サーバの置き方・メールアドレス・移行元を 1 つずつ聞きながら進めます。マスターパスワードと Secret Key は、エージェントに伝えません。WSL で Windows Hello を使う構成では、エージェントが CLI を動かし、利用者は WebUI の承認（パスキー）と Windows Hello で応じます。パスワードが必要な操作は、利用者が自分のターミナルで行います。

**手で進める**：手元で試すなら、下の「試してみる」に沿って進めます。常設するときの手順は [docs/agents/setup.md](docs/agents/setup.md) を、エージェントに頼まずにそのまま読んで進めてください。

常設するときに入れるもの（今は常設でも試用のためのものです。上の状態のとおり、本番のシークレットは入れないでください）：

> 公開直後は Releases に配布物がまだ無いことがあります。そのときは下の「試してみる」の手順で手元からビルドして試してください。

| 入れるもの | 入手先 | 手順 |
|---|---|---|
| サーバと WebUI | このリポジトリの `Dockerfile` からイメージを作る | [serk-server をコンテナで動かす](docs/server-container.md) |
| CLI（Linux・WSL2。x86_64） | [Releases](https://github.com/yukimasaki/serk/releases) の `serk-<版>-x86_64-linux.tar.gz`。glibc 2.39 以上（Ubuntu 24.04、Debian 13 など）。無ければ、手元でビルドする | [CLI を入れる](docs/agents/setup.md#4-cli-を入れるlinux-と-wsl) |
| Windows サービス（WSL2 で Windows Hello を使うとき） | Releases の `serk-setup-<版>.exe` | [下の節](#windows-サービスサービスモードを入れる削除する) |
| Chrome 拡張 | `extension/` をビルドする（Chrome ウェブストアと Releases には無い） | [手で入れて試す](extension/README.md#手で入れて試す) |

## 名前の由来

**SE**cret **R**ust **K**ey / **SE**c**R**et **K**eeper。古ノルド語の `serkr`（鎧・鎖帷子）にかけ、シークレットをゼロ知識の鎧で守る意味を込めています。

## 試してみる

手元でサーバと WebUI を立ち上げて、ブラウザと CLI で同じ Vault を読み書きするまでの手順です。Linux と WSL2（Ubuntu などのディストロの中）で実行します。試用向けなので、本物のシークレットは入れないでください。

### 1. リポジトリを取得し、前提を入れる

```sh
git clone https://github.com/yukimasaki/serk.git && cd serk
```

- C コンパイラ（Debian / Ubuntu なら `sudo apt install build-essential`）
- Rust（[rustup](https://rustup.rs/)。使うバージョンと `wasm32-unknown-unknown` は `rust-toolchain.toml` で指定しています）
- [Bun](https://bun.sh/)
- `cargo-about`（WebUI に入れる第三者ライセンスの一覧を作る。`cargo install cargo-about --version 0.9.3 --locked --features cli`）
- `wasm-bindgen-cli`（`Cargo.lock` の `wasm-bindgen` と同じバージョン）

```sh
version=$(grep -A1 '^name = "wasm-bindgen"$' Cargo.lock | sed -n 's/^version = "\(.*\)"$/\1/p')
cargo install wasm-bindgen-cli --version "$version" --locked
```

### 2. サーバを起動する

```sh
./scripts/dev-up.sh
```

必要なものをビルドしてから `serk-server` を起動し、開く URL、DB のファイル、CLI を試すためのコマンドを表示します。初回のビルドは数分かかります。止めるには Ctrl+C を押します。

- DB は `~/.local/share/serk-dev/serk.db` です（`SERK_DATABASE_URL` で変えられます）
- 待ち受けは `127.0.0.1:8080` です（`SERK_BIND=127.0.0.1:8081 ./scripts/dev-up.sh` のように変えられます。以下の URL も読み替えてください）

### 3. ブラウザで登録し、アイテムを作る

1. <http://localhost:8080> を開き、「アカウントを作成」を押す（`127.0.0.1` で開くと、パスキーを登録できません）
2. メールアドレス（例：`dev@example.com`）と 12 文字以上のマスターパスワードを入力して「次へ」を押す
3. 表示された **Secret Key を控える**（あとから表示できません。CLI のログインにも使います）。「Secret Key を保管しました」にチェックして「アカウントを作成」を押す
4. メールアドレス、マスターパスワード、Secret Key でログインする
5. 「新規 Vault」で、名前を `dev` にして作成する
6. 検索の横の「＋」（アイテムを追加）で、タイトルを `api`、フィールド名を `token` にし、値に適当な文字列を入れて「保存」を押す

### 4. CLI で読む

別のターミナルを開き、まず起動用スクリプトが表示した 2 つの `export` の行を実行します。次のような行です。

```sh
export SERK_HOME='<データのディレクトリ>/serk-dev/cli'
export PATH='<CLI をビルドしたディレクトリ>':"$PATH"
```

`SERK_HOME` は、試用の CLI の状態を普段使いの状態（`~/.config/serk`）と分けるための指定です。以下のコマンドは、この 2 行を実行したターミナルで流してください。マスターパスワードと Secret Key はターミナルで聞かれます。

```sh
serk login --server http://127.0.0.1:8080 --email dev@example.com --no-agent
serk read serk://dev/api/token

# 値をファイルに書かず、子プロセスの環境変数に渡す
API_TOKEN=serk://dev/api/token serk run -- sh -c 'echo "API_TOKEN は ${#API_TOKEN} 文字です"'

# CLI で作ったアイテムは、WebUI の「同期」で表示される
serk item create db --vault dev --generate password

# 状態と一覧を JSON で読む（エージェントやスクリプトから使う。フィールドの値は出ない）
serk status --json
serk vault list --json
serk item list --vault dev --json

# .env の変数を、1 つのアイテムの hidden のフィールドにまとめて入れる（標準入力なら `-`）
serk import env .env --vault dev --title app
serk read serk://dev/app/DATABASE_URL
```

パスキーを登録したアカウントでは、`serk login` が承認の URL とコードを出し、ブラウザで WebUI の承認ページを開きます。ターミナルに出たコードと同じことを確認してパスキーで承認すると、ログインが終わります（SSH の先などでブラウザが開かなければ、URL をほかのデバイスのブラウザで開きます）。パスキーが手元に無いときは `--recovery-code` を付けると、復旧コードをターミナルで聞きます。パスキーの登録と削除は、WebUI の設定で行います。試用のサーバでは、登録も、そのあとの WebUI でのログインも、`http://localhost:8080` で開いて行います（CLI の `--server` は `http://127.0.0.1:8080` のままで構いません）。

`import env` は、読み手（Next.js・Bun・Node.js）で解釈が割れる行（引用符の閉じ忘れ、`$NAME` の展開、`"` の中のバックスラッシュなど）が 1 つでもあれば、行の番号と理由だけを出し、アイテムを作りません。取り込んだら、元の `.env` の名前を変えて Next.js や Bun が読まない状態にし、アプリが `serk run`（`--env-file` に参照を書く）や `serk inject` で動くことを確認してから削除してください。取り込むものと決まりは [docs/help/import.md](docs/help/import.md) にあります。取り込めたことを確かめるまで、元のデータと `.env` は削除しないでください。

ワンタイムパスワード（型 `totp`）のフィールドには、サービスが発行したセットアップキー（Base32 の文字列か `otpauth://` の URI）を入れます。今のコードは `serk item get <アイテム> --vault <Vault> --otp` で読めます（標準出力にはコードだけを出します。フィールドが 2 つ以上あるときは `--field` で選びます）。WebUI では、アイテムの詳細に今のコードと残りの秒数が出ます。

Bitwarden（Vaultwarden を含む）から乗り換えるときは、Bitwarden の「保管庫をエクスポート」で形式に「.json」（暗号化なし）を選んで書き出すか、`bw export --format json` で書き出し、そのファイルを取り込みます。

```sh
serk import bitwarden bitwarden_export.json --vault dev
```

- 取り込むもの：ログイン（ユーザー名・パスワード・URL・ワンタイムパスワード）、カード（名義人・ブランド・カード番号・有効期限・セキュリティコード）、セキュアメモ、SSH 鍵、カスタムフィールド（text・hidden・boolean）、メモ。フォルダはタグになる。カード番号とセキュリティコードは hidden のフィールドにする
- 取り込まないもの：ID、パスキー、パスワードの履歴、添付ファイル。ID は「取り込めなかったアイテム」に名前と理由を出す
- URL の照合方式がドメイン以外（ホスト・完全一致など）の URL は、自動入力の候補に使わない text のフィールドで取り込む。Bitwarden の設定の「既定の URI 一致検出」がドメインのまま（変えていない）なら、`--default-match domain` を付ける（付けなければ text になる）。変えていた・分からないときは付けない
- マスターパスワードの再確認は引き継がない。再確認を付けていたアイテムは「注意」に出す
- タイトルに使えない文字（空白や記号）は `-` に置き換える。Vault に同じタイトルのアイテムがあれば作らないので、同じファイルを 2 回流しても重複はできない
- 暗号化した書き出しは読めない。取り込んだら、書き出したファイルを削除する

1Password から乗り換えるときは、サインインした 1Password CLI（`op`）から直接読むか、1Password の「データをエクスポート」で書き出した 1PUX（`.1pux`）を読みます。どちらも、まず保管庫の一覧を出し、取り込む保管庫と、入れる先の serk の Vault を `--map` で 1 つずつ指定します。指定しなかった保管庫は取り込みません。

```sh
serk import 1password --list                # op から。1PUX なら serk import 1password export.1pux --list
serk import 1password --map "Private=personal" --map "Engineering=work" --ref-map op-refs.tsv
```

- `--list` は、保管庫ごとの名前・ID・アイテム数・取り込める数と、取り込めない種類とその数を出す。値は読まない（`op` では `op vault list` と保管庫ごとの `op item list` を呼び、`op item get` は呼ばない）
- `--map` の左は 1Password の保管庫の名前か ID、右は serk の Vault の名前か ID。同じ名前の保管庫が 2 つあるときは ID で指定する。入れる先の Vault は先に `serk vault create` で作っておく。`--map` は最後の `=` で左右に分けて前後の空白を削り、左は ID、合わなければ名前と、1 文字も違わずに比べる（大文字と小文字を区別し、Unicode の正規化はしない）
- `--json` を付けると、一覧と結果を JSON で出す
- 取り込むもの：ログイン（ユーザー名・パスワード・ウェブサイト・ワンタイムパスワード）、クレジットカード（名義人・ブランド・番号・有効期限・セキュリティコード）、パスワード、API 認証情報、セキュアメモ、SSH 鍵（OpenSSH の形式）、データベース、サーバー。セクションとカスタムフィールド、タグ。保管庫の名前はタグになる。カード番号とセキュリティコードは hidden のフィールドになり、有効期限は年と月に分けて取り込む
- 取り込まないもの：ほかの種類（個人情報など）、アーカイブしたアイテム、添付ファイル、パスキー、パスワードの履歴、ほかのアイテムへのリンク。アイテムごとに「取り込めなかったアイテム」か「注意」に名前と理由を出す
- フィールドの名前はアイテムの中で重ならないようにする（`password-2` など）。タイトルの決め方と、2 回流しても重複を作らないことは Bitwarden と同じ
- ウェブサイトの URL は、照合方式がドメインのものだけを自動入力の候補にする。照合方式が無い URL（`op` から読んだすべての URL、1PUX で mode が無い・空・`default` の URL と、URL の一覧が無く `overview.url` だけの URL）は、既定では自動入力の候補に使わない text のフィールドで取り込む（1Password で照合を狭めていた URL を、ほかのホストに出さないため）。1Password の設定で既定の照合方式を変えていないと利用者が確認したときは、`--default-match domain` を付けると、候補になる url のフィールドで取り込む（`--list` には付けられない）
- `op item get` で中身を読めなかったアイテムがあると、ほかのアイテムを取り込んだうえで、0 以外の終了コードで止まる。再実行すると、取り込んだアイテムはスキップして残りを取り込む
- 呼ぶ 1Password CLI は、PATH の `op`、無ければ `op.exe`。WSL では、Windows の 1Password アプリと連携できる（Windows Hello でサインインできる）`op.exe` を先に呼ぶ。`--op <パス>` を付けると、そのプログラムだけを呼ぶ（`op.exe` が PATH に無いときや、WSL の `op` を使うとき）。`op` が見つからない、サインインしていないときは、何をすればよいかを出して止まる

`.env` やテンプレートに書いていた `op://保管庫/アイテム/フィールド` の参照は、`--ref-map` で書き出した対応表（1 行に `op://…` と `serk://…` をタブ区切りで 1 組。所有者だけが読める権限で書く）を使って、`serk import rewrite-refs` で `serk://…` に書き換えます。

```sh
serk import rewrite-refs .env config.tpl --ref-map op-refs.tsv --dry-run   # 置き換える件数を見る（書き換えない）
serk import rewrite-refs .env config.tpl --ref-map op-refs.tsv
```

- 置き換えるのは、`.env` の値（`KEY=op://…`、`export KEY=…`、引用符で囲んだ値。`serk run --env-file` と同じ読み方で読むので、`serk run` が読めない行と、値のあとにコメントがある行は置き換えない）と、テンプレートの `{{ op://… }}`（`{{ serk://… }}` になる）のうち、対応表の `op://…` と 1 文字も違わない参照だけ（大文字と小文字も区別する）
- 出すのは、ファイルごとの置き換えた件数と、置き換えたあとも `op://` が残る行の番号だけ。値・参照・行の中身は出さない。`--json` で JSON にする
- 書き換えは同じディレクトリの一時ファイルに書いてから置き換え、権限は元のファイルのまま。シンボリックリンク・ほかのユーザーのファイル・ハードリンクのあるファイル・所有者以外に権限のあるファイル（`0644` など）は書き換えない（`--dry-run` でも断る。権限は `chmod 600` で直す）。`op://` が残るか、書き換えられないファイルがあると、0 以外の終了コードで終わる
- `op run --env-file` は `serk run --env-file` に、`op inject` は `serk inject` に、そのファイルの `op://` が残らなくなってから置き換える

対応表について：

- `op://…` は、`op` から読んだときは `op` が返す参照、1PUX のときは名前から組み立てた参照。1Password の参照に書けない文字（英数字・空白・`-`・`_`・`.` 以外）を含む名前や、前後に空白のある名前は、1Password では ID で書くので、1PUX からは組み立てずに、載せなかった数と理由を結果に出す
- 載るのは、その回に作ったアイテムだけ（同じタイトルのアイテムが Vault に先にあって取り込まなかったものは載らない）。既にあるファイルは上書きせずに止まるので、再実行するときは別のファイル名を指定する
- 同じ `op://…` が 2 つ以上のアイテムを指すとき（同じ名前の保管庫を別々の Vault に取り込んだときなど）は、どちらを指すか決まらないので載せない。フィールドの名前が `serk://` の参照に使えない、元の参照にタブか改行がある参照も載せない。どれも数と理由を結果に出す
- serk の Vault の名前が重なるとき、または名前が `serk://` の参照に使えない形のときは、`serk://` の参照に Vault の ID を使い、そのことを結果に出す
- SSH 鍵は OpenSSH の形式で取り込み、対応表には `?ssh-format=openssh` の付いた参照と付いていない参照の両方を載せる（付いていない参照で読んでいたアプリには、OpenSSH の形式の鍵が渡る）
- 保管庫やアイテムを ID で書いていた参照は、`op` から読んだときに `op` が同じ形の参照を返さなければ載らない。残った行は、`--list` の ID と照らして手で書き換える

- `--no-agent` は、Windows サービスを使わず、Linux カーネルの鍵束でロックを解除する指定です。WSL2 では必ず付けてください
- ロック解除は 15 分で切れます。切れたら `serk unlock` を実行してください

最初からやり直すときは、次の順に削除します。

1. `export` の 2 行を実行したターミナルで `serk purge` を実行する。確認に表示されるディレクトリが `serk-dev/cli` であることを確認してから `y` を入力する（`SERK_HOME` を指定していないターミナルで実行すると、普段使いの CLI の状態が消えます）
2. サーバを止める
3. 起動用スクリプトが `DB :` に表示したファイルを、同じ名前の `-wal`・`-shm` のファイルと一緒に削除する

## Windows サービス（サービスモード）を入れる・削除する

WSL2 から使うとき、鍵を保存する Windows サービスを入れます（[ADR 0011](docs/adr/0011-isolate-win-agent-from-same-user-code.md)）。同じ Windows ユーザーで動くほかのプログラム（AI エージェントが書いて動かすコードなど）から、保存した鍵を守るためです。

前提：

- Windows 11（x64）で、Windows Hello（PIN か生体認証）を設定してあること
- 自分のアカウントで管理者に昇格できること（管理者が別のアカウントのデバイスには、まだ対応していません。#48）

### 入れる

公開直後は Releases に配布物がまだ無いことがあります。配布物が出るまでは、この手順は使えません。

1. Releases から `serk-setup-<バージョン>.exe` と `SHA256SUMS` を落とし、PowerShell の `Get-FileHash serk-setup-<バージョン>.exe` の値が `SHA256SUMS` と同じことを確認する
2. `serk-setup-<バージョン>.exe` を開く。配布物にまだ署名が無いので、SmartScreen が「Windows によって PC が保護されました」を出します。［詳細情報］→［実行］で進めてください（Smart App Control を有効にしているデバイスでは、署名が入るまで実行できません）
3. ユーザー アカウント制御（UAC）で［はい］を押す。管理者の確認はこの 1 回だけです
4. Windows Hello の確認に応じる。承認の鍵が作られ、サービスに登録されます。最後に「サービスモードで登録済み」と出れば終わりです
5. WSL では、Releases の `serk-<バージョン>-x86_64-linux.tar.gz` を展開し、`serk` を `PATH` の通ったディレクトリに置く（GitHub Actions の `ubuntu-latest` でビルドしているので、それより古い glibc のディストリビューションでは動きません。そのときは、このリポジトリを手元でビルドしてください）。`serk agent status` で、サービスモードになっていることが分かります。今まで user モードで使っていたなら、`serk agent migrate` で鍵とポリシーをサービスへ移します

`serk-setup.exe` は、もう一度実行しても問題ありません。入っているバージョンが同じなら MSI をスキップし、登録が済んでいれば何もしません。同じデバイスのほかの Windows ユーザーも、それぞれ `serk-setup.exe` を流して登録します。

管理者が MSI だけを入れる場合は、`msiexec /i serk-<バージョン>-x64.msi` のあとで、各利用者が自分のアカウントのまま管理者として `"C:\Program Files\serk\serk-win-agent.exe" enroll` を流します（UAC がもう 1 回出ます）。

### WebUI から Vault の鍵を保存する

WSL2 で Windows サービスを使い、WebUI と CLI で同じサーバ・バージョン 2 のアカウントに
ログインしておきます。CLI のログインには `serk login --approval` を使えます。

1. 初回だけ `serk agent pair-web` を実行します。Windows のブラウザで WebUI の登録の画面が開くので、
   パスキーでロックを解除し、［登録を開始］を押します。Windows の承認ウィンドウに出た 6 桁のコードを、
   WebUI の 3 つの候補から選び、Windows Hello で承認します。Chrome 拡張機能を使えないときだけ、
   `serk agent pair-web --manual` で、WebUI の `?pair-local=` の画面のコードを CLI に打ち込みます。
2. `serk agent deposit-vault <Vault ID>` を実行し、表示された WebUI で対象を確認して
   ［保存］を押します。Windows Hello で承認すると、その Vault を CLI で使えます。

登録を更新するときは `serk agent pair-web --replace` を使います（アカウントの鍵を再生成したあとなど）。
`--manual` のペアリングコードは、その画面を閉じても、同じブラウザから同じコードで再開できます。
各 Vault の保存では、サーバが認証済みの要求と対象サービスに封じた応答を一時的に中継します。
WebUI から保存した鍵は CLI で使えます。Windows Hello で作った Vault の鍵も、同じ手順で保存し直せます。
残っている鍵を Vault ごとに削除するには `serk agent forget --vault <Vault ID>` を使います。

### 上げる

新しいバージョンの `serk-setup-<バージョン>.exe` を流します。サービスを止めて実行ファイルを置き換え、起動し直します。登録と保存した鍵は残ります。

### 削除する

「設定」→「アプリ」→「インストールされているアプリ」の serk から、アンインストールします（`msiexec /x serk-<バージョン>-x64.msi` でも同じ）。消えるのは、`C:\Program Files\serk` の実行ファイル・`WebView2Loader.dll`・`THIRD-PARTY-NOTICES.txt` とフォルダ（中にほかのファイルが残っていれば、フォルダは残ります）、サービス `serk-agent` の登録、イベントログのソースの登録です。サービスを削除すると、WSL の CLI は user モードに戻ります。

次のものは残ります。入れ直すと、そのまま使えます。

- `C:\ProgramData\serk`：サービスに保存した鍵・登録・ポリシー。必要なければ、アンインストールのあとで、管理者の PowerShell から `Remove-Item -Recurse -Force C:\ProgramData\serk` で削除します
- Windows Hello の承認の鍵（`serk-approval-v1`）：入れ直したときに鍵が無ければ、`serk-setup.exe` が作り直して登録し直します

同じデバイスの別の Windows ユーザーの登録だけを削除するときは、管理者の PowerShell で `Stop-Service serk-agent`、`Remove-Item -Recurse -Force C:\ProgramData\serk\agent\<その利用者の SID>`、`Start-Service serk-agent` の順に流します（その利用者が保存した鍵も消えます）。

user モードのエージェントのデータ（`%LOCALAPPDATA%\serk`）は、インストーラーもアンインストールも触りません。このフォルダには、同じ Windows ユーザーで使っているすべての serk のアカウントの鍵が入っています。`serk agent migrate` と `serk agent forget --user-mode` が扱うのは、ログインしているアカウントの鍵だけです。サービスモードへ移したあとで削除するときは、次の順に行います。

1. user モードで使っていた serk のアカウントごとに、WSL でそのアカウントにログインして `serk agent migrate` を流す（移し終えたアカウントの鍵は、migrate が削除します。削除し損ねたと出たら `serk agent forget --user-mode` を流します）
2. Windows からサインアウトしてサインインし直す（user モードのエージェントは、サインアウトで終わります）
3. すべてのアカウントを移し終えたか、移していないアカウントの鍵は破棄してよい（ログインし直して保存し直す）と確認してから、PowerShell（管理者でなくてよい）で `Remove-Item -Recurse -Force "$env:LOCALAPPDATA\serk"` を流す

## 特徴

- **セルフホスト可能・単一バイナリ運用**：Rust サーバ（`axum`）＋ SQLite（WAL モード）を既定とし、軽量に運用可能（将来 PostgreSQL へ拡張可能）
- **ゼロ知識暗号化（E2EE）**：クライアント側でのみ復号。マスターパスワード + 128bit Secret Key の二要素鍵導出。Rust 暗号コアを CLI・Windows サービス・WebUI（WASM）で共有
- **軽量な WebUI**：React + Vite の純 SPA を Rust サーバから静的配信（`rust-embed`）。クライアント側メモリ検索と仮想スクロールで軽快に動作
- **Windows Hello × WSL2 IPC 連携**：Windows サービスが Windows Hello によるロック解除・段階承認（通常 Vault は時間キャッシュ、本番 Vault は毎回の承認）を管理し、WSL2 側 CLI からは軽量 interop ブリッジ経由で安全に利用
- **強力な CLI とテンプレート配布エンジン**：
  - 1Password CLI（`op`）型の汎用読み書き（`item` / `read` / `run` / `inject`、ランダム生成＋即保存）
  - 宣言的なテンプレートを解釈して `.env` 生成・必須チェック・`--dry-run`・外部コマンドへの標準入力渡しを行う汎用エンジン（テンプレート定義自体は利用側リポジトリに同梱）
- **汎用データモデル**：開発・運用のシークレットのほか、ログイン情報・ワンタイムパスワード・カード・SSH 鍵も入れられる

## ワークスペース構成

- `crates/serk-core`：暗号処理、鍵導出、データモデル、シリアライズ（ネイティブ / WASM 共通）
- `crates/serk-wasm`：`serk-core` の `wasm-bindgen` ラッパー
- `crates/serk-server`：HTTP API サーバ・同期ストレージ・WebUI 静的配信
- `crates/serk-cli`：CLI 本体（汎用読み書き＋テンプレート配布エンジン）
- `crates/serk-win-agent`：Windows サービス（Windows Hello + Named Pipe IPC）および WSL2 interop ブリッジ
- `crates/serk-win-setup`：`serk-setup.exe`（MSI を埋め込み、1 回の昇格で MSI と承認の鍵の登録を流す）
- `installer/wix`：Windows サービスの MSI（WiX v6。`.github/workflows/release.yml` がタグで作る）
- `web/`：React + TypeScript + Vite の純 SPA WebUI

## 開発

必要なものは「試してみる」の前提と同じです。WebUI の `bun run typecheck` / `test` / `build` / `dev` は、先に `serk-wasm` をビルドして `web/src/wasm/pkg` に JS のバインディングを出します（`bun run wasm`）。

```sh
# Rust
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
cargo check -p serk-wasm --target wasm32-unknown-unknown

# WebUI
cd web
bun install --frozen-lockfile
bun run typecheck && bun run lint && bun run test && bun run build
```

`serk-server` は `web/dist` を release ビルドに埋め込みます。待ち受けアドレスと DB は環境変数 `SERK_BIND`（既定 `127.0.0.1:8080`）と `SERK_DATABASE_URL`（既定はカレントディレクトリの `sqlite://serk.db?mode=rwc`）で変えられます。差分同期の削除記録は 90 日で消えます（`SERK_TOMBSTONE_RETENTION_DAYS` で日数を変えられます。`0` なら削除しません。それより長く同期していなかったデバイスは、次の同期で全件を再取得します）。使う人のアカウントを作ったあとは、`SERK_SIGNUPS_ALLOWED=false` でアカウントの登録を閉じられます（既定は開いています）。WebUI の開発サーバ（`bun run dev`）は `/api` を `serk-server` へプロキシします。

パスキーや Chrome 拡張機能をほかのデバイスから HTTPS で試すときは、`./scripts/dev-server.sh up` で、試す用のアカウントとデータの入った開発用のサーバを Tailscale の HTTPS（tailnet の中だけ）で立ち上げられます。手順は [docs/dev-server.md](docs/dev-server.md) にあります。

## ドキュメント

- [ADR 一覧（Architecture Decision Records）](docs/adr/README.md)
- [serk-server をコンテナで動かす（Dockerfile・設定・バックアップ）](docs/server-container.md)
- [開発用のサーバ（試す用のアカウントの seed と Tailscale の HTTPS）](docs/dev-server.md)
- [同思想 OSS および Windows Hello / WSL IPC 調査（2026-12）](docs/research/oss-landscape-2026-12.md)
- [セットアップの手順（エージェント向け）](docs/agents/setup.md)
- [移行（`serk import`）で取り込むものと、決まり](docs/help/import.md)
- [移行の手順（エージェント向け）](docs/agents/import.md)
- [アカウントの鍵の再生成（漏えいを疑ったときの手順）](docs/help/account-key-rotation.md)
- [アカウントの鍵の再生成の手順（エージェント向け）](docs/agents/account-key-rotation.md)
- [署名鍵の交換と失効の手順（エージェント向け）](docs/agents/creator-key-revocation.md)
- [CI の runner と検査](docs/ci.md)
- [脆弱性の報告と、守るもの・守らないもの](SECURITY.md)
- [serk を開発するときの規約](AGENTS.md)

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org).

**署名対象（Scope）**

serk が無償の OSS として配布する Windows 向けの成果物にのみ署名します。対象は、Windows インストーラ（`serk-<version>-x64.msi`）、MSI を埋め込んだ `serk-setup-<version>.exe`、MSI に含まれる自前ビルドの PE 4 種（`serk-win-agent.exe`、`serk-wsl-bridge.exe`、`serk-approver.exe`、`serk-native-host.exe`）、および Linux 向け tar.gz（`serk-<version>-x86_64-linux.tar.gz`）に同梱する `serk-wsl-bridge.exe` です。Linux 用の `serk` ELF、Docker イメージ、Chrome 拡張機能、`SHA256SUMS`、`serk-native-host.json`、`THIRD-PARTY-NOTICES.txt` には署名しません（tar.gz 自体も Authenticode の対象外で、`SHA256SUMS` で完全性を確認します）。

MSI と `serk-setup.exe` に同梱する `WebView2Loader.dll` は、`webview2-com-sys` が同梱する Microsoft 製 WebView2 SDK のローダー（MIT ライセンス、`third-party/static/webview2.txt`）で、serk がビルドしたバイナリではありません。そのため serk の証明書では署名せず、ビルド時に SHA-256 を検証したうえで元の形で同梱します。

**署名方針（Signing policy）**

- 無償で配布する OSS の成果物のみに署名し、マルウェアや potentially unwanted programs（PUP）を含みません
- 脆弱性の探索・悪用や、実行環境のセキュリティ機構を回避するための機能を含みません。承認を自動で通すテスト用の部品は、リリース用のビルドから除外し、`.github/check-test-support.py` で検査します
- 署名対象のすべてのバイナリは、このリポジトリ（`https://github.com/yukimasaki/serk`）のソースコード・ビルドスクリプト・CI 設定から、GitHub Actions の GitHub-hosted runner でビルドします
- 自前のプロジェクト以外の成果物には署名しません。各リリースの署名は、下記の Approvers（承認者）による手動承認を経てから行います
- アンインストールの手順は [README の「Windows サービス（サービスモード）を入れる・削除する」](#windows-サービスサービスモードを入れる削除する) の「削除する」に記載しています

**プライバシーポリシー（Privacy policy）**

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.

serk は、利用者が設定したセルフホストのサーバへ暗号文を同期するほかは、利用者が指定した通信先へデータを送信しません。Windows 向けの署名対象バイナリ・インストーラは、テレメトリ、ライセンス確認、サードパーティの分析サービスへの送信を行いません。承認画面で使用する Microsoft Edge WebView2 ランタイムについては、Microsoft のプライバシーに関する告知（`THIRD-PARTY-NOTICES.txt` および WebView2 のドキュメント）に従います。

**チーム役割（Team roles）**

すべてのメンバーが、GitHub と SignPath の両方で多要素認証（MFA）を有効にします。

- **Authors（作成者）**：リポジトリの `maintainers` 権限を持つメンバー。ソースコード、ビルドスクリプト、CI 設定を追加レビューなしで変更できます
- **Reviewers（レビュー者）**：リポジトリの `maintainers` / `owners` 権限を持つメンバー。外部からの変更（pull request など）は、必ずチームメンバーのレビューを経てから取り込みます
- **Approvers（承認者）**：リポジトリの `owners` 権限を持つメンバー。各署名リクエストが対象のリリースに相当することを確認し、手動で承認または却下します

Members / role references: [Maintainers](https://github.com/yukimasaki/serk/people?query=role%3Amaintain), [Owners](https://github.com/yukimasaki/serk/people?query=role%3Aowner)

## ライセンス

Apache License 2.0（`Apache-2.0`）
