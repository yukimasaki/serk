# serk のセットアップ（エージェント向けの手順）

利用者に「serk をセットアップして」と頼まれた AI エージェントが、上から順に進める手順です。手で進める人も、そのまま読めます。
serk が何かを説明するときは、[README](../../README.md) の冒頭を使ってください。今使っているシークレットマネージャーや `.env` からの移行は、[import.md](import.md) にあります。

## 最初に守ること

1. **秘密の値を会話に出さない。** マスターパスワード、Secret Key、取り込むシークレットの値を、利用者に貼らせない・聞かない。コマンドの引数、環境変数、ファイルにも書かない
2. **ログインと解錠は [#235](https://github.com/yukimasaki/serk/issues/235) を直すまで、利用者に実行してもらう。** `serk register`・`serk login`・`serk unlock` は、制御端末（`/dev/tty`）から直接読みます。エージェントのシェルには端末が無いので、`端末（/dev/tty）を開けません` で止まります。利用者に、自分の端末でコマンドを流すよう頼んでください。`script`・`expect` などで端末を作り、代わりに入力しないでください
   - パスキーを登録したアカウントでは、`serk login` が承認の URL とコードを出して待ちます。利用者に、ブラウザの承認の画面でコードを確かめてパスキーで承認してもらってください。パスキーが手元に無ければ、`--recovery-code` を付けて流し直してもらい、復旧コードを入れてもらいます
3. **解錠のあとは、エージェントが流してよい。** 利用者が解錠すると（Linux と `--no-agent` の WSL は、カーネルの鍵束に 15 分）、同じ OS のユーザーで動くエージェントのシェルから、`serk status`・`serk vault ...`・`serk import ...`・`serk item list` を流せます。切れたら、利用者に `serk unlock` を頼みます
4. **取り込み元のファイルの中身を読まない。** Bitwarden の書き出しや `.env` を `cat`・`head`・エディタで開かず、パスを CLI に渡すだけにします
5. **利用者には、決めることだけを 1 つずつ聞く。** 調べれば分かること（OS、入っているコマンド）は聞きません

## 1. 環境を調べる（聞かずに調べる）

```sh
uname -s                                   # Linux / Darwin
grep -qi microsoft /proc/version && echo WSL
command -v serk && serk --version
command -v cc cargo bun docker
```

| 環境 | CLI | WebUI・Chrome 拡張 | Windows Hello で解錠 |
|---|---|---|---|
| Linux | 使える | 使える | — |
| Windows + WSL2 | WSL の中で使える | 使える | 使える（Windows の常駐エージェント） |
| macOS | まだ使えない | 使える | — |
| Windows（WSL なし） | まだ使えない | 使える | — |

CLI は、端末からのパスワードの入力と、解錠した鍵の置き場所（カーネルの鍵束）が、今は Linux だけに対応しています。macOS と WSL の無い Windows では、そのことを利用者に伝え、サーバと WebUI だけを用意します（下の 2・3 と 6 の WebUI での登録）。

## 2. 聞くこと（この順に、1 つずつ）

1. **サーバ**：次のどれにするか
   - a. すでに動いている serk のサーバを使う → URL を聞く
   - b. この PC で試す（本物のシークレットは入れない。Linux と WSL だけ） → 3-b
   - c. 常設する（Docker で動かし、TLS 終端のプロキシの後ろに置く） → 3-c
2. **メールアドレス**（ログインに使う。秘密の値ではないので会話で聞いてよい）
3. **WSL のときだけ：Windows Hello で解錠するか**（使うなら 5。使わないなら、以下のコマンドに `--no-agent` を付ける）
4. **移行するか**：1Password、Bitwarden・Vaultwarden、`.env` のどれから移すか → [import.md](import.md)

## 3. サーバを用意する

### 3-a. すでにあるサーバ

```sh
curl -fsS https://serk.example.com/api/v1/health    # {"status":"ok",...} が返れば届いている
```

CLI が受け付けるサーバの URL は `https://` だけです（`127.0.0.1` などのループバックだけ `http://` も使えます）。

### 3-b. この PC で試す（Linux と WSL）

起動用のスクリプトは GNU の道具（`find -printf` など）を使うので、Linux と WSL でだけ動きます。macOS と WSL の無い Windows では、すでにあるサーバを使うか、3-c の Docker のイメージで試してください。

このリポジトリを取得し、[README の「試してみる」](../../README.md#試してみる) の前提を入れてから、起動用のスクリプトを流します。サーバは前面で動き続けるので、エージェントがバックグラウンドで起動します。

```sh
git clone https://github.com/yukimasaki/serk.git && cd serk
./scripts/dev-up.sh
```

スクリプトは、開く URL（既定は `http://127.0.0.1:8080`）と、CLI を使うための `export` の 2 行を出します。以下のコマンドは、その 2 行を流したシェルで流してください（利用者の端末にも、同じ 2 行を流してもらいます）。

### 3-c. 常設する

[serk-server をコンテナで動かす](../server-container.md) に沿って、イメージを作り、TLS 終端のプロキシの後ろに置きます。プロキシの設定とドメインは利用者の環境で違うので、置き方は利用者に確かめながら進めてください。

その文書の例は、登録を閉じた（`SERK_SIGNUPS_ALLOWED=false`）まま起動します。新しく立てたサーバでは、6 の登録の前に `true` にしてコンテナを作り直し、登録が済んだらすぐ `false` に戻して、`/api/v1/auth/registration-params` が 403 を返すことを確かめます（[登録は、既定では…](../server-container.md#設定環境変数) の手順）。

## 4. CLI を入れる（Linux と WSL）

3-b で試すときは、スクリプトが CLI もビルドするので、この節は飛ばします。

[Releases](https://github.com/yukimasaki/serk/releases) に `serk-<版>-x86_64-linux.tar.gz` があれば、それを展開して `serk` を `PATH` の通ったディレクトリに置きます。無いときは、このリポジトリからビルドします（C コンパイラと [rustup](https://rustup.rs/) が要ります）。

```sh
cargo build --release --locked -p serk-cli
mkdir -p ~/.local/bin
install -m 0755 target/release/serk ~/.local/bin/serk
command -v serk && serk --version
```

`command -v serk` で見つからなければ、`~/.local/bin` が `PATH` に入っていません。利用者のシェルの設定（`~/.bashrc` など）に足してよいかを聞いてから足します。エージェントのシェルでは `export PATH="$HOME/.local/bin:$PATH"` を流してから続けます。

## 5. Windows の常駐エージェントを入れる（WSL で Windows Hello を使うときだけ）

1. エージェントが [Releases](https://github.com/yukimasaki/serk/releases) で使うバージョンを確かめ、同じリリースの `serk-setup-<版>.exe` と `SHA256SUMS` の公開 URL から、WSL の `curl -fL` で取得します。リリースへの認証が必要なら、WSL で同じタグを指定して `gh release download` を使います。`sha256sum` でインストーラーの SHA-256 を計算し、`SHA256SUMS` の同名ファイルの値と一致することを確認してから、Windows の一時フォルダに置きます。一時フォルダは WSL から `powershell.exe -NoProfile -Command '[System.IO.Path]::GetTempPath()'` で取得し、末尾の CR/LF を除き、`wslpath -u` で変換します
2. エージェントが、次のように WSL からインストーラーを起動します。`setup_path` は配置したファイルの WSL 側の絶対パスです。`WSLENV` の `/p` で Windows のパスに変換して渡します

   ```sh
   SERK_SETUP_EXE="$setup_path" WSLENV="${WSLENV:+$WSLENV:}SERK_SETUP_EXE/p" \
     powershell.exe -NoProfile -Command 'Start-Process -FilePath $env:SERK_SETUP_EXE'
   ```

   [WSL から Windows の実行ファイルを起動する方法](https://learn.microsoft.com/en-us/windows/wsl/filesystems)・[PowerShell の Start-Process](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/start-process?view=powershell-5.1)
3. UAC と Windows Hello の確認には、利用者が画面で応じます。SmartScreen が表示された場合の画面操作は [README の「入れる」](../../README.md#入れる) にあります。6 でログインしたあとに、エージェントが `serk agent status` でサービスモードを確認します

Releases に `serk-setup-<版>.exe` が無いときは、利用者にそう伝え、`--no-agent`（カーネルの鍵束で解錠する）で進めます。あとから常駐エージェントに切り替えるときは、`serk logout` のあとで `--no-agent` を付けずに `serk login` し直します。

## 6. アカウントを作り、ログインする（利用者の端末で）

[#235](https://github.com/yukimasaki/serk/issues/235) を直すまで、利用者に次のコマンドを自分の端末で流すよう頼みます。URL とメールアドレスは、2 で決めた値に置き換えて渡します。

```sh
# Linux と、Windows Hello を使わない WSL
serk register --server https://serk.example.com --email dev@example.com --no-agent

# Windows Hello を使う WSL（5 で常駐エージェントを入れたあと。--no-agent を付けない）
serk register --server https://serk.example.com --email dev@example.com
```

利用者に、先に次のことを伝えます。

- マスターパスワード（12 文字以上）を 2 回聞かれる
- Secret Key が表示される。パスワードとは別の安全な場所に控え、確認のためにもう一度入力する。**Secret Key は、あとから表示できず、会話にも貼らない**
- 終わると、そのままログインと解錠が済む

`このメールアドレスは登録済みです` で止まったときや、すでにアカウントがあるときは、`serk register` の代わりに `serk login`（引数は同じ）を頼みます。WebUI（サーバの URL をブラウザで開き［新規登録］）で作ってから `serk login` してもかまいません。macOS と WSL の無い Windows では、WebUI で登録して終わりです。

`このサーバはアカウントの登録を受け付けていません` で止まったら、そのサーバは登録を閉じています。サーバの管理者に開けてもらうよう、利用者に伝えます。

利用者が終わったと言ったら、エージェントが確かめます。

```sh
serk status --json   # "logged_in":true で、"server" と "email" が利用者の言ったものと同じこと
serk agent status    # Windows Hello を使う WSL だけ。サービスモードになっていること
```

`serk status --json` が `--json` を知らないと言って失敗したら、`--json` に対応する前の CLI です。新しいリリースに上げるか、このリポジトリからビルドし直します。

### 6-b. Windows サービスと WebUI をペアリングする（Windows Hello を使う WSL）

Vault の鍵を WebUI から預ける前に、WebUI と Windows サービスをペアリングします（#277）。Chrome 拡張を入れた同じ端末で行います。

1. エージェントが `serk agent pair-web` を流します（登録を更新するときは `--replace`）。端末の入力は要りません
2. Windows のブラウザで WebUI の「Windows サービスの登録」の画面が開きます。ロック中なら、利用者にパスキーで解錠してもらいます
3. 利用者が［登録を開始］を押すと、Windows の承認の画面に 6 桁の確認コードが出ます。同じコードを、WebUI の 3 つの候補から選んでもらいます
4. 利用者が Windows の承認の画面で［登録］を押し、Windows Hello に応じます。WebUI に「登録しました。」と出れば終わりです。CLI も登録を確かめて終わります

- コードが合わない、または［同じコードがない］のときは、登録を中止します。利用者に、Windows の承認の画面で［拒否］を押してもらいます
- Chrome 拡張を使えないときだけ、`serk agent pair-web --manual` を使います。WebUI の `?pair-local=` の画面でコードを作り、CLI に打ち込む今までの形です
- エージェントが `serk agent pair-web --json` で流すと、最後に `{"paired":true}` だけが標準出力に出ます（URL と案内は標準エラー）

## 7. Vault を作る

利用者に Vault の名前を聞き（例：`dev`、`personal`）、エージェントが作ります。名前は `serk://<Vault>/<アイテム>/<フィールド>` の参照に使うので、文字・数字・`-`・`_`・`.` だけにします（空白や `/` は使えない。`serk vault create` はほかの文字があると作らずに止まる）。同じ名前の Vault は作れません。

Windows Hello を使う WSL（常駐エージェントの方式）では、`serk vault create` がマスターパスワードを聞くので、エージェントは流しません。利用者に `serk vault create <名前> && serk vault list --json` を自分の端末で流してもらい、出た JSON を貼ってもらいます（[#234](https://github.com/yukimasaki/serk/issues/234) を直すまでの案内）。

```sh
serk vault create dev
serk vault list --json    # "vaults" に "name":"dev" があること
```

移行のために Windows Hello だけで通常 Vault を作る場合は、[移行手順の初回登録](import.md)を済ませ、`serk vault create dev --require-windows-hello` を実行します。

本番の値を入れる Vault には `--sensitive` を付けます。Windows の常駐サービスで毎回の承認を有効にするには、エージェントが対象を指定して次のコマンドを実行します。

```sh
serk agent set-policy --from-marks --vault <VaultのID>
```

利用者は対象の Vault、外れる時間付きの許可、ブラウザ拡張への公開範囲を承認画面で確認し、Windows Hello で承認します。複数の対象に変更がある場合は、最大 20 件ずつ承認画面が開きます。途中で別のポリシーが適用された場合は、取り込む前に同じコマンドで全対象を確認し直します。エージェントは、適用されたか、すでに毎回の承認になっていることを確認してから、高機密の Vault への取り込みを始めます。反映に失敗した場合や、利用者が承認しなかった場合は、その Vault への取り込みを保留します。 [ADR 0004 の 6](../adr/0004-windows-hello-wsl-ipc-and-approval.md#6-高機密の印からポリシーを作る125)

## 8. 移行する

移す元があれば、[import.md](import.md) に進みます。

## 9. 使い方を伝える

最後に、利用者に次のことを伝えます。

- 値を 1 つ読む：`serk read serk://<Vault>/<アイテム>/<フィールド>`
- 値をファイルに書かずにアプリへ渡す：`serk run --env-file .env.serk -- <コマンド>`（`.env.serk` には `API_TOKEN=serk://dev/api/token` のように参照だけを書く）
- テンプレートに差し込む：`serk inject -i config.tpl -o config.yaml`
- 解錠は 15 分で切れる。切れたら `serk unlock`
- WebUI は、サーバの URL をブラウザで開く

## 困ったとき

| 出たもの | 原因と対処 |
|---|---|
| `端末（/dev/tty）を開けません` | エージェントのシェルで、パスワードを聞くコマンドを流した。利用者に自分の端末で流してもらう |
| `カーネルの鍵束を使えません（この OS には対応していません）` | macOS か、WSL の無い Windows で CLI を流した。CLI はまだ使えない |
| `このサーバはアカウントの登録を受け付けていません` | サーバが登録を閉じている。サーバの管理者に頼む |
| ``ロックされています。`serk unlock` を実行してください`` | 解錠が切れた。利用者に自分の端末で `serk unlock` を流してもらう |
| `Windows の serk を更新してください` | Windows のサービス（serk-win-agent.exe）がペアリングの新しい形を知らない版。利用者に `serk-setup-<版>.exe` で入れ直してもらう |
| `ペアリングが中止されたか、期限が切れました。もう一度実行してください` | WebUI で取りやめたか、要求の期限（5 分）が切れた。もう一度 `serk agent pair-web` を流す |
| WebUI に `Chrome 拡張をインストールしてください` | Chrome 拡張が無い（またはこのページからつながらない）。入れてもらう |
| WebUI に `Chrome 拡張を更新してください` | Chrome 拡張が古い。更新してもらう |
| WebUI に `このサーバを Chrome 拡張に登録してください` | 拡張がこのサーバの origin の権限を持っていない。WebUI のログインのときに許可してもらう |
| `WebUI のペアリングは登録済みです` | もう登録済み。`serk agent pair-web --replace` で更新する |
| `ペアリングの試行が多すぎます` | `pair_commit` の回数の上限（10 分に 5 回）。10 分ほど待ってからやり直す |
| サーバに届かない | `curl -fsS <URL>/api/v1/health` で確かめる。http の URL は、ループバックのときしか使えない |
