# serk のセットアップ（エージェント向けの手順）

利用者に「serk をセットアップして」と頼まれた AI エージェントが、上から順に進める手順です。手で進める人も、そのまま読めます。
serk が何かを説明するときは、[README](../../README.md) の冒頭を使ってください。今使っているシークレットマネージャーや `.env` からの移行は、[import.md](import.md) にあります。

## 最初に守ること

1. **秘密の値を会話に出さない。** マスターパスワード、Secret Key、復旧キー（`RK-` で始まる。アカウントの復旧に使う）・復旧コード（2 段階認証の代わりに使う）、取り込むシークレットの値を、利用者に貼らせない・聞かない。コマンドの引数、環境変数、ファイルにも書かない。復旧キーと復旧コードは、利用者が自分の端末かブラウザで直接入力する
2. **ログインと解錠は、エージェントのシェルから流せるものと、利用者の端末が要るものを分ける。** エージェントのシェルには制御端末（`/dev/tty`）が無いので、パスワードや Secret Key を聞くコマンドは流せません（`端末（/dev/tty）を開けません`）。`script`・`expect` などで端末を作り、代わりに入力しないでください
   - **Windows Hello を使う WSL（5 で常駐エージェントを入れた WSL）**：エージェントが `serk login --approval --server <URL> --email <メール>` と `serk unlock` を流せます。ログインは WebUI の承認（パスキー）、解錠は Windows Hello です。利用者には、CLI が出した URL の画面で、端末名とコードを CLI の表示と照らして承認してもらいます
   - **Linux と、`--no-agent` を付ける WSL**：`serk register`・`serk login`・`serk unlock` は制御端末から読むので、利用者に自分の端末で流してもらいます。パスキーを登録したアカウントでは、`serk login` が承認の URL とコードを出して待つので、利用者にブラウザで承認してもらいます（パスキーが手元に無ければ `--recovery-code` を付けて流し直してもらい、復旧コードを入れてもらいます。これは 2 段階認証の代わりで、マスターパスワードを忘れたときの復旧キーとは別です）
   - `serk login --approval` は `--no-agent` と一緒に使えません（引数のエラーになる）。承認にはパスキーが要るので、無いアカウントでは WebUI の設定で登録してもらうか、パスワードでのログインに切り替えます
3. **解錠のあとは、エージェントが流してよい。** 解錠すると（Linux と `--no-agent` の WSL は、カーネルの鍵束に 15 分。WSL の常駐エージェントの方式は、預けた鍵を Windows Hello で使う）、同じ OS のユーザーで動くエージェントのシェルから、`serk status`・`serk vault ...`・`serk import ...`・`serk item list` を流せます。切れたら、WSL の常駐エージェントの方式はエージェントが `serk unlock`、Linux と `--no-agent` の WSL は利用者に `serk unlock` を頼みます
4. **`serk logout` と `serk purge` は、エージェントの判断で流しません。** 常駐エージェントの方式では、`--require-windows-hello` で作った Vault の鍵もこの端末から消えます。パスワードでは預け直せず、WebUI からの預け直しが要ります。流す前に、このことを利用者に伝えて了承を得ます。漏えいの疑いで急ぐときは、利用者の判断で先に流してかまいません（消えた Vault の ID は、コマンドが出します）。
5. **取り込み元のファイルの中身を読まない。** Bitwarden の書き出しや `.env` を `cat`・`head`・エディタで開かず、パスを CLI に渡すだけにします
6. **利用者には、決めることだけを 1 つずつ聞く。** 調べれば分かること（OS、入っているコマンド）は聞きません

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

[Releases](https://github.com/yukimasaki/serk/releases) に `serk-<版>-x86_64-linux.tar.gz` があれば、それを展開して `serk` を `PATH` の通ったディレクトリに置きます。無いときは、このリポジトリからビルドします。

```sh
command -v cc cargo    # 無ければ、C コンパイラと rustup（https://rustup.rs/）を入れる
git clone https://github.com/yukimasaki/serk.git && cd serk    # 手元にリポジトリが無いときだけ（3-b で取得済みなら飛ばす）
cargo build --release --locked -p serk-cli
mkdir -p ~/.local/bin
install -m 0755 target/release/serk ~/.local/bin/serk
command -v serk && serk --version
```

`cc` か `cargo` が無ければ、導入に 5〜15 分かかることを利用者に伝えて了承を得てから入れます。ビルドの成果物は `target/release/serk` です。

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

## 6. アカウントを作り、ログインする

### 6-a. まだアカウントが無いとき

利用者のターミナルを使わずに済ませるなら、WebUI の［アカウントを作成］で作ってもらいます（サーバの URL をブラウザで開く）。Secret Key は登録の画面に出るので、利用者が控えます。

`serk register --server https://serk.example.com --email dev@example.com` は、マスターパスワード（12 文字以上、2 回）と、表示した Secret Key の確認を制御端末から読むので、利用者の端末でだけ流します。Secret Key はあとから表示できず、会話にも貼りません。

`このサーバはアカウントの登録を受け付けていません` で止まったら、そのサーバは登録を閉じています。サーバの管理者に開けてもらうよう、利用者に伝えます。

macOS と WSL の無い Windows では、WebUI で登録して終わりです（CLI はまだ使えません）。

### 6-b. ログインと解錠

2 で決めたサーバとメールアドレスを、次のコマンドに埋めます。

**Windows Hello を使う WSL（常駐エージェントの方式）**

エージェントがログインし、利用者は出た画面で承認します。

```sh
serk login --approval --server https://serk.example.com --email dev@example.com
```

- CLI が、WebUI の承認の URL・端末名・コードを出して待ちます。利用者に、URL をブラウザで開いてもらい、端末名とコードが CLI の表示と同じことを確かめて、パスキーで承認してもらいます（ログインしていない WebUI でも承認できます）
- 承認にはパスキーが要ります。無ければ、先に WebUI の設定のパスキーの節で登録してもらうか、パスワードでの `serk login` に切り替えます
- WebUI と Windows サービスがまだペアリングしていないときは、初回だけ [6-c](#6-c-windows-サービスと-webui-をペアリングするwindows-hello-を使う-wsl) を行います。エージェントが `serk agent pair-web` を流し、利用者が WebUI と Windows Hello で承認します。Vault の鍵の預託と、Vault 作成用の公開鍵の登録は、このペアリングのあとに行えます
- そのあと、エージェントが `serk unlock` を流します。Windows Hello の承認だけで解錠されます
- 預けるよう案内された Vault は、`serk vault list --json` の ID を使って 1 つずつ預けてもらい、もう一度 `serk unlock` を流します

  ```sh
  serk agent deposit-vault <Vault ID>
  serk unlock
  ```

  WebUI にログインして解錠した状態で、対象を確かめて［鍵を預ける］を押し、Windows Hello で承認します。1 つも預けていないと `serk unlock` は止まり、一部だけなら警告を出して残りの Vault は使わずに続きます
- サーバの設定：パスキーの承認には、サーバに WebAuthn のオリジンが要ります（`SERK_PUBLIC_URL`。ループバックで試すときは既定の `http://localhost:<port>`）。版 2 への切り替えには `SERK_KEY_HIERARCHY_V2` が要ります。無効のサーバでは承認が通らないので、サーバの管理者に頼むか、パスワードでの `serk login` に切り替えます

**Linux と、`--no-agent` の WSL（カーネルの鍵束の方式）**

利用者が、自分の端末で流します。エージェントは代わりに入力しません。

```sh
# アカウントがまだ無いとき（6-a の代わりに登録から）
serk register --server https://serk.example.com --email dev@example.com --no-agent

# アカウントがあるとき
serk login --server https://serk.example.com --email dev@example.com --no-agent
```

- `--no-agent` は、Windows Hello を使わないときだけ付けます（Linux では付けなくても同じ動きです）
- マスターパスワードと Secret Key を聞かれます。解錠は 15 分で切れるので、切れたら利用者に `serk unlock` を端末で流してもらいます
- `このメールアドレスは登録済みです` で止まったら、`serk register` の代わりに `serk login`（引数は同じ）を頼みます

**パスキーが使えず、マスターパスワードも分からないとき**

パスワードでのログインに切り替えるときも、先に `serk logout` は流しません。そのまま `serk login` し直せば、預けてある鍵を引き継ぎます。

パスワードでのログインに切り替える前に、「マスターパスワードは分かりますか？」を 1 回だけ聞きます。

- 分かるなら、利用者の端末で `serk login --server <URL> --email <メール>` を流してもらいます（Linux と `--no-agent` の WSL は `--no-agent` 付き）。
- 分からないなら、CLI では復旧しません。`serk login --recovery-code` は 2 段階認証の復旧コードを通すだけで、マスターパスワードを忘れた場合には使えません。WebUI のログインの画面の［マスターパスワードを忘れた場合］（`/help/forgot-password`）から［復旧キーを使用］に進んでもらい、復旧キー・Secret Key・新しいマスターパスワードをブラウザで入力してもらいます。パスキーを登録したアカウントでは、そのあとパスキーか未使用の復旧コードも求められます。Secret Key も無いと、復旧キーでは戻せません。
- 復旧キーも無い（作っていない・無くした）なら、データは読めないことを正直に伝え、作り直す道（同じ画面の「アカウントを作り直す」）を案内します。
- 復旧すると、すべてのセッションが失効します。そのあと、CLI でもログインし直してもらいます。

### 6-c. Windows サービスと WebUI をペアリングする（Windows Hello を使う WSL）

Vault の鍵を WebUI から預ける前に、WebUI と Windows サービスをペアリングします（#277）。Chrome 拡張を入れた同じ端末で行います。

0. 事前確認（利用者に 1 回で聞く）：「Chrome に serk の拡張は入っていますか？ 最新ですか？ 拡張のアイコンを開いて［このサーバを許可］が出ていたら、先に押してください」。確かめてから 1 に進みます
1. エージェントが `serk agent pair-web` を流します（登録を更新するときは `--replace`。下の確認が必要です）。端末の入力は要りません
2. Windows のブラウザで WebUI の「Windows サービスの登録」の画面が開きます。ロック中なら、利用者にパスキーで解錠してもらいます
3. 利用者が［登録を開始］を押すと、Windows の承認の画面に 6 桁の確認コードが出ます。同じコードを、WebUI の 3 つの候補から選んでもらいます
4. 利用者が Windows の承認の画面で［登録］を押し、Windows Hello に応じます。WebUI に「登録しました。」と出れば終わりです。CLI も登録を確かめて終わります

`pair-web` を流したあと、利用者に「WebUI に［登録を開始］のボタンが出ましたか？ それとも拡張についてのメッセージが出ましたか？」と聞きます。メッセージが出たら、下の表の拡張の項に従います。メッセージが出たまま待たないでください（5 分で期限が切れます）。

- コードが合わない、または［同じコードがない］ときは、登録を中止します。利用者に、Windows の承認の画面で［拒否］を押してもらったうえで、次のように判断します
  - 承認の画面で［登録］を押していないなら、`--replace` を付けずに `serk agent pair-web` をもう一度流します
  - ［登録］を押したあとなら、Windows の側だけが登録済みになっています。下の `--replace` の確認をしてから、`--replace` を付けて流します
  - 不一致が 2 回続く、または利用者が始めていない承認画面が出たなら、再試行せずに中止します。「別のアカウントやブラウザの操作が混ざっている可能性があります」と伝え、利用者が自分のブラウザと承認画面だけで操作しているかを確かめてから再開します
- `--replace` でやり直すと、同じアカウント（origin とアカウント ID の組）でそれまでに登録したすべてのブラウザのペアリングが無効になり、やり直しの番号が進みます。WebUI から預けていた Vault の鍵（`:w:`）を拡張機能で使い続けるには、WebUI から預け直し、Vault 作成用の受取先を登録し直します。**流す前に必ず利用者の了承を得ます。** 聞く文面：「この操作は、このアカウントで登録済みのすべてのブラウザのペアリングを無効にします。WebUI から預けた Vault の鍵は、あとで預け直す必要があります。続けますか？」。了承が無ければ流しません。流したあとは、CLI の案内の順に進めます。エージェントが、公開鍵の登録（`serk account register-vault-creator`）と、挙がった Vault の `serk agent deposit-vault <Vault ID>` を 1 つずつ流し、利用者がそれぞれを WebUI と Windows Hello で承認します
- 常駐サービスは、WebUI から預けた鍵の記録（`key-records.json`）とペアリングのやり直しの番号（`web-pairing-numbers.dpapi`）を `%ProgramData%\serk\agent\<SID>\` に保存します。移行や再インストールの際はこのフォルダを退避します（前の版のサービスに戻すと、やり直し番号や記録を見ない動作に戻ります）
- Chrome 拡張を使えないときだけ、`serk agent pair-web --manual` を使います。WebUI の `?pair-local=` の画面でコードを作り、CLI に打ち込む今までの形です
- エージェントが `serk agent pair-web --json` で流すと、最後に `{"paired":true}` だけが標準出力に出ます（URL と案内は標準エラー）

### 6-d. 確かめる

```sh
serk status --json   # "logged_in":true で、"server" と "email" が決めた値と同じこと
serk agent status    # Windows Hello を使う WSL だけ。サービスモードになっていること
```

`serk status --json` が `--json` を知らないと言って失敗したら、`--json` に対応する前の CLI です。新しいリリースに上げるか、このリポジトリからビルドし直します。

## 7. Vault を作る

利用者に Vault の名前を聞き（例：`dev`、`personal`）、エージェントが作ります。名前は `serk://<Vault>/<アイテム>/<フィールド>` の参照に使うので、文字・数字・`-`・`_`・`.` だけにします（空白や `/` は使えない。`serk vault create` はほかの文字があると作らずに止まる）。同じ名前の Vault は作れません。

**Windows Hello を使う WSL（常駐エージェントの方式）**

```sh
serk vault create dev --require-windows-hello
serk vault list --json    # "vaults" に "name":"dev" があること
```

- 常駐サービスが作れるときは、作成のたびに Windows Hello で承認します。マスターパスワードは聞きません
- この道には、サーバの `SERK_PUBLIC_VAULT_WRAP=true`（既定は無効）、Vault 作成用の公開鍵の登録（`serk account register-vault-creator`。初回は `--initialize`）、版 2 のアカウントが要ります。登録のコマンドはエージェントが流し、利用者は WebUI の画面でパスキーと Windows Hello の承認を行います
- `--require-windows-hello` は必ず付けます。付けないと、この道が使えないときにマスターパスワードを聞く道へ進みます
- `サーバの公開鍵ラップによる Vault 作成が無効です` か `Windows Hello による Vault の作成を利用できません` で止まったら、利用者に WebUI の［新規 Vault］で作ってもらいます。続けて、エージェントが `serk vault list --json` で ID を確かめ、`serk agent deposit-vault <Vault ID>` を流します。利用者は WebUI と Windows Hello で承認します（6-b の預け方と同じ）
- 高機密の Vault は、常駐サービスでは作れません（`--sensitive` を付けた作成も同じです）。WebUI の［新規 Vault］で高機密にして作ってもらいます。作ってもらったら、エージェントが `serk agent deposit-vault <Vault ID>` を流し、利用者が WebUI と Windows Hello で承認します。続けて、下の「毎回の承認」を設定します
- 名前と高機密の印は、あとから変えられます。エージェントが `serk vault edit <Vault ID> --name <新しい名前>`（印は `--sensitive`・`--no-sensitive`）を流すか、利用者が WebUI で変えます。WebUI で変えたあとの `serk vault list` で名前が ID のまま、または印が `?` なら、エージェントが `serk unlock` を流します。ポリシーを設定した端末では、`serk unlock` では変わらず、次にその Vault へ書き込むときに確かめます（毎回の承認にした Vault では、そのとき承認が 1 回増えます）。**高機密の印を付けただけでは、毎回の承認にはなりません**（下の「毎回の承認」の設定が要ります）

**Linux と、`--no-agent` の WSL（カーネルの鍵束の方式）**

鍵束が解錠していれば、エージェントが `serk vault create dev` を流せます。ロックされていれば、利用者に端末で `serk unlock` を頼みます（`serk unlock` はパスワードを聞くので、エージェントは流せません）。高機密は `serk vault create dev --sensitive` で作れます。

本番の値を入れる Vault は高機密にします（WebUI で作るときは高機密のチェック、Linux の CLI は `--sensitive`）。

**毎回の承認（Windows の常駐サービスを使う WSL）**

高機密の印だけでは、解錠中は承認なしで読めます。読むたびに Windows Hello の承認を求めるには、次を設定します。鍵をどう預けた Vault でも使え、マスターパスワードは要りません。

1. エージェントが、対象を指定して流します。CLI が、対象の Vault を「名前（ID）」で出します

   ```sh
   serk agent set-policy --from-marks --vault <Vault ID>
   ```

2. 利用者が、Windows の承認の画面で、対象の Vault、外れる時間付きの許可、ブラウザ拡張への公開範囲を確かめ、Windows Hello で承認します。画面には ID しか出ないことがあるので、エージェントは CLI が出した名前と ID を伝え、行の先頭に出る ID が同じかを見比べてもらいます
3. エージェントが、適用されたか、すでに毎回の承認になっていることを CLI の結果で確かめます。`serk agent status` に、その Vault の警告が出ないことも見ます

- 設定すると、その Vault に出していた時間付きの許可と、ブラウザ拡張への公開は外れます
- 複数の Vault は `--vault` を並べて渡せます。最大 20 件ずつ承認の画面が開きます。途中で別のポリシーが適用されたと出たら、同じコマンドを流し直します
- 利用者が承認しなかったときは、流し直しません。失敗したときの進め方は、[import.md の 2](import.md#2-聞くことこの順に1-つずつ) にあります。どちらも、設定できるまで、その Vault への取り込みは保留します
- 決まった理由は [ADR 0004 の 6](../adr/0004-windows-hello-wsl-ipc-and-approval.md#6-高機密の印からポリシーを作る125) にあります

## 8. 移行する

移す元があれば、[import.md](import.md) に進みます。

## 9. 使い方を伝える

最後に、利用者に次のことを伝えます。

- 値を 1 つ読む：`serk read serk://<Vault>/<アイテム>/<フィールド>`
- 値をファイルに書かずにアプリへ渡す：`serk run --env-file .env.serk -- <コマンド>`（`.env.serk` には `API_TOKEN=serk://dev/api/token` のように参照だけを書く）
- テンプレートに差し込む：`serk inject -i config.tpl -o config.yaml`
- 解錠は時間がたつと切れる（Linux と `--no-agent` の WSL の鍵束は 15 分）。切れたら `serk unlock`（WSL の常駐エージェントの方式はエージェントが流せ、Windows Hello で解錠する）
- サーバのセッションが切れたら、WSL の常駐エージェントの方式は `serk login --approval`、それ以外は利用者の端末で `serk login`
- WebUI は、サーバの URL をブラウザで開く

## 10. 新しい版に更新する（すでに使っている端末）

### 10-1. 更新する

1. Windows Hello を使う WSL では、更新の前に、エージェントが `serk vault list --json` の結果（ID、`name`、`sensitive`）を控えます。`name` の出る Vault が、この PC で使えていたものです。**更新すると、鍵を預け直すまで名前も高機密の印も出なくなる**ので、必ず先に控えます
2. サーバを更新します。管理者が別なら、頼みます
3. Windows の serk（[5](#5-windows-の常駐エージェントを入れるwsl-で-windows-hello-を使うときだけ) と同じ手順で、新しい `serk-setup-<版>.exe` を実行する）、CLI（[4](#4-cli-を入れるlinux-と-wsl)）、Chrome 拡張を、続けて更新します。**片方だけ更新すると、拡張にログインできません。** 全部が済むまで、`serk unlock` と `serk login` は流しません
4. エージェントが、`serk --version` と `serk agent status`（`mode=service`）を確かめます。利用者には、`chrome://extensions` で拡張の版を見てもらい、開いている WebUI のタブを再読み込みしてもらいます

### 10-2. 更新のあとに 1 回だけすること（Windows Hello を使う WSL）

常駐エージェントに預けた鍵と、拡張に出す Vault の許可は、サーバの URL とアカウントごとに分かれました。前の版で預けた鍵と許可は使えないので、**鍵の預け直し → 拡張に出す Vault の許可** の順に、1 回だけやり直します。Vault の中身は変わりません。

始める前に、利用者に伝えます：「更新のあと、この PC で使う Vault を選んでもらい、Vault ごとに 1 回、WebUI と Windows Hello で鍵を預け直します。拡張で使う Vault は、もう一度選びます。拡張の画面に［キャンセルしてログアウト］が出ても、終わるまで押さないでください」

1. エージェントが、使える鍵の無い Vault を確かめます。サーバにつながっている必要があります（オフラインでは預け直せません）

   ```sh
   serk sync
   serk status --json    # "undeposited_vaults" が、使える鍵の無い Vault の ID
   ```

   **`undeposited_vaults` には、前からこの PC に預けていない Vault も入ります。** 全部は預けず、10-1 の 1 で控えた名前を見せて、この PC で使う Vault を利用者に選んでもらいます。勧めるのは、控えで `name` が出ていた Vault だけです。選ばなかった Vault は預けません
2. 鍵を預け直します。端末のログインの方法で分かれます

   | 端末 | すること |
   |---|---|
   | `serk login --approval` でログインした | エージェントが、選ばれた ID ごとに `serk agent deposit-vault <Vault ID>` を流す。利用者は、WebUI に出た Vault の名前を見て［鍵を預ける］を押し、Windows Hello で承認する。全部済んだら、エージェントが `serk unlock` を流す（1 つも預けないうちに流すと、預けるよう案内して止まる） |
   | マスターパスワードでログインした | 利用者に、自分の端末で `serk unlock` を流してもらう。マスターパスワードを 1 回聞かれ、**更新の前にこの PC に鍵を預けていた Vault のうち、パスワードで開けるものが、選ばなかったものも含めて全部預けられる**。預けたことのない Vault は預けられない。使わない Vault は、先に `serk agent forget --vault <Vault ID>` で登録を解除できる。CLI が ID を挙げた Vault（Windows Hello で作ったもの）は、使うものだけ、エージェントが `serk agent deposit-vault <Vault ID>` を流す。預ける Vault を選びたければ、`serk unlock` の前に `serk login --approval` でログインし直し、上の行で進める |

   名前を控えずに更新したときは、エージェントが `undeposited_vaults` の ID を 1 つずつ `deposit-vault` に渡し、利用者が WebUI の［預託する Vault を確認］に出た名前で決めます。使わない Vault なら［キャンセル］を押してもらい、エージェントは待っているコマンドを止めます
3. エージェントが、もう一度 `serk status --json` を流し、**選んだ Vault が `undeposited_vaults` に残っていないこと**を確かめます。選ばなかった Vault は残ったままで構いません
4. **高機密の Vault は、使う前に毎回の承認にします。** 預けただけでは、解錠中に承認なしで読めます。エージェントが `serk vault list --json` で `sensitive` が `true` のものを探し（`serk unlock` のあとに出る）、中身を読む前に流します。すでに設定してあれば、何も変わりません（[7](#7-vault-を作る) の「毎回の承認」）

   ```sh
   serk agent set-policy --from-marks --vault <Vault ID>
   ```

5. 拡張で使う Vault を利用者に聞き、**1 回のコマンドにまとめて**許可します。分けて許可したときと、更新の前と違う Vault を選んだときは、拡張で WebUI のパスキーの承認も要ることがあります

   ```sh
   serk agent extension-vaults --add <Vault ID> --add <Vault ID>
   ```

   先に、利用者に WebUI の［設定］を開いてもらい、「アカウント ID」を見てもらいます。Windows の承認の画面では、次を見比べてもらいます

   - 「サーバ」：WebUI を開いているアドレスの、`https://` からポートまでと同じ
   - 「アカウント ID」：WebUI の［設定］の「アカウント ID」と同じ（秘密の値ではない）
   - 増える Vault の **ID**：行の先頭に出る ID が、エージェントが伝えた ID と同じ（後ろの括弧の中は名前。名前だけでは確かめられず、名前に書かれた ID も数えない）

   エージェントも、`serk status --json` の `origin` と `account_id` を伝えます（無ければ、先に `serk sync` を流す）。ただし、同じ PC のほかのプログラムが書き換えられる控えの値なので、WebUI と違えば WebUI のほうを正しいとみなします。**どれかが違えば［拒否］してもらい、そこで止めます**
6. 利用者に拡張を開いてもらい、［Windows Hello でロックを解除］を押してもらいます。承認の画面の「要求されたサーバ」と「要求されたアカウント ID」が 5 と同じこと、「受取先の指紋」が拡張の表示と同じことを見て、［解錠］を押してもらいます。どれかが違えば［拒否］してもらい、そこで止めます

- **拡張にログインするサーバの URL は、CLI と同じにします**（`serk status --json` の `origin`）。`localhost` と `127.0.0.1` のように、同じサーバでも書き方が違うと別のサーバとみなし、鍵は渡りません
- 毎回の承認にした Vault の設定は、そのまま残ります。拡張には出せません
- 許可をやめるときは `serk agent extension-vaults --remove <Vault ID>` を流します。どのサーバとアカウントの拡張にも出なくなります

Linux と、`--no-agent` の WSL では、することはありません。

## 症状別の決定表（異常系・やり直し）

まずこの表で次の操作を決めます。文面と詳しい手順は 6-c にあります。

| 症状 | 最初にすること | `--replace` | 利用者への確認 |
|---|---|---|---|
| 確認コードが一致しない（まだ［登録］を押していない） | ［拒否］→ `serk agent pair-web` を再実行 | 付けない | 要らない |
| 確認コードが一致しない（［登録］を押したあと） | ［拒否］→ 了承を得る | 付ける | 要る（6-c の文面） |
| WebUI に拡張のメッセージ（未導入・古い・サーバ未許可） | 下の表の拡張の項に従う | 付けない | 要らない |
| `WebUI のペアリングは登録済みです` | 本当に更新が必要かを確かめる | 条件付きで付ける | 要る |
| マスターパスワードを忘れた | 6-b の分岐（WebUI の復旧キーによる復旧） | 付けない | 復旧キーと Secret Key は利用者の画面で入力 |
| ペアリングに 3 回失敗した | 中止し、原因（拡張・コード・承認）を利用者と確かめて 10 分待つ | 付けない | 原因の確認 |

## 困ったとき

| 出たもの | 原因と対処 |
|---|---|
| `端末（/dev/tty）を開けません` | エージェントのシェルで、パスワードや Secret Key を聞くコマンドを流した。WSL の常駐エージェントの方式なら `serk login --approval`・`serk unlock` に切り替える。ほかは利用者の端末で流してもらう |
| `承認ログインには WSL2 の Windows 常駐エージェントが必要です` | `--no-agent` を付けたか、WSL でない（Linux）。パスワードでの `serk login` を利用者の端末で流してもらう |
| `このサーバでは承認ログインを利用できません` | サーバがパスキーの承認に対応していない（`SERK_PUBLIC_URL` が未設定など）。パスワードでの `serk login` を利用者の端末で流してもらう |
| 承認の画面でパスキーが出ない・承認が通らない | そのアカウントにパスキーが無い、版 2 でない、Account Key の作り直しが途中、のどれか。WebUI の設定でパスキーを登録してもらう。直らなければパスワードでの `serk login` を利用者の端末で流してもらう |
| `エージェントに接続できません` | 常駐エージェントが入っていない・動いていない。5 を済ませる |
| `先に serk agent pair-web で WebUI を登録してください` | WebUI と Windows サービスがペアリングしていない。エージェントが `serk agent pair-web` を流し、利用者が WebUI と Windows Hello で承認する（[6-c](#6-c-windows-サービスと-webui-をペアリングするwindows-hello-を使う-wsl)） |
| `名前と高機密の印を確認できていない Vault が … 個あります`（`Vault が見つかりません` に続くこともある）・`serk vault list --json` の `name` が `null` | 鍵は登録済みで、Vault の今の名前だけを確認できていない。エージェントが、表示の `serk vault refresh <Vault ID>` を流す（サーバと同期してから確認するので、オフラインでは失敗する）。毎回の承認の Vault では Windows の承認の画面が出るので、先に利用者に伝える。サーバのデータも高機密の印も変わらない |
| `この PC に鍵を登録していない Vault が … 個あります` | 解錠は済んでいる。この PC で使わない Vault なら、することは無い。使うなら、エージェントが `serk agent deposit-vault <Vault ID>` を流し、利用者が WebUI と Windows Hello で承認する。すべて登録するなら、利用者の端末で `serk unlock --rekey` を流してもらう（マスターパスワードと Secret Key を聞かれる） |
| `この PC に登録した Vault のうち … 個が、ローカルのキャッシュにありません` | 手元のキャッシュが、登録した Vault まで同期されていない。登録は変わっていない。エージェントが `serk sync` を流し、成功したら、元のコマンドを流し直す（パスワードを聞くコマンドは、利用者の端末で流してもらう）。同期しても同じエラーになるなら、サーバを古いバックアップに戻した可能性がある。利用者に伝え、その Vault を使わないことを確かめてから、表示のコマンドを流す |
| `サーバの応答の形式が不正です` | サーバが、受け付けられない形の ID などを返した。サーバが壊れているか、乗っ取られた疑いがある。応答は取り込んでいない。流し直さずに止め、利用者とサーバの管理者に伝える |
| `エージェントの鍵か名前が古い Vault … マスターパスワードを入力してください` | 登録した Vault の鍵が変わったか、更新のあとの登録が済んでいない。使う Vault なら [10-2](#10-2-更新のあとに-1-回だけすることwindows-hello-を使う-wsl)。この PC で使わない Vault なら、利用者に確かめてから、エージェントが `serk agent forget --vault <Vault ID>` で登録を解除し、`serk unlock` を流し直す |
| `serk agent deposit-vault <Vault ID>` で Vault の鍵を預けてください | エージェントに鍵が未預託。エージェントが `serk agent deposit-vault <Vault ID>` を流し、利用者が WebUI と Windows Hello で承認する。`--require-windows-hello` で作った Vault も同じ手順で預けられる。パスワードで預けるなら、利用者の端末で `serk unlock --rekey`（`--require-windows-hello` で作ったまま鍵をローテーションしていない Vault は飛ばされ、CLI が Vault ID と次の操作を出す） |
| `serk agent deposit-vault` が `Vault 作成用の公開鍵を … 登録してください` で止まる | [7](#7-vault-を作る) の登録を先に行い、流し直す |
| `この Vault の別の鍵が、この端末に残っています` | 利用者に伝えてから、エージェントが `serk agent forget --vault <Vault ID>` でその Vault の鍵を消し、`serk agent deposit-vault <Vault ID>` を流し直す |
| `Vault … に書き込みませんでした` か `Vault … の名前を確かめられません`（`鍵が入れ替わったか、サーバが別の暗号文を返した疑いがあります` が続く） | 預けた鍵が、その Vault の今の鍵と違う。書き込みはされていない。エージェントが利用者に伝え、了承を得てから、表示のとおり `serk agent forget --vault <Vault ID>` で鍵を消し、預け直す。`serk agent deposit-vault <Vault ID>` が出ていれば、エージェントが流し、利用者が WebUI と Windows Hello で承認する。`serk unlock --rekey` が出ていれば、利用者の端末で流してもらう。WebUI の登録に心当たりが無いなら、預け直す前に `serk agent pair-web --replace` で登録をやり直す（[6-c](#6-c-windows-サービスと-webui-をペアリングするwindows-hello-を使う-wsl) の確認をしてから）。預け直しても同じ表示が出たら、流し直さずに止め、利用者に伝える |
| `アイテム … を復号できません` か `履歴（版 …）を復号できません`（`預けた鍵が入れ替わった疑いもあります` が続く） | 原因は 1 つに決まらない。エージェントが、同じ Vault のほかのアイテムも読めないかを確かめる。どれも読めなければ鍵が違うので、上の行と同じ手順で預け直す。読めないのが一部だけなら、サーバの古い版か改ざんの疑いなので、鍵は消さずに止め、利用者に伝える |
| `この操作（サーバとアカウントごとの鍵の保管）に対応していません` | Windows のサービス（serk-win-agent.exe）が古い。鍵は送られていない。利用者に、CLI と同じ版の `serk-setup-<版>.exe` で入れ直してもらい、[10-2](#10-2-更新のあとに-1-回だけすることwindows-hello-を使う-wsl) に進む |
| `serk の CLI を更新してください` | CLI が古い。エージェントが、Windows の serk と同じ版に上げる（[4](#4-cli-を入れるlinux-と-wsl)） |
| `エージェントに預けた Vault … の鍵が古いか、まだ預けていません` | 更新のあとの預け直しが済んでいないか、鍵がローテーションされた。更新の直後なら [10-2](#10-2-更新のあとに-1-回だけすることwindows-hello-を使う-wsl)。そうでなければ、`serk login --approval` の端末はエージェントが `serk agent deposit-vault <Vault ID>` を、マスターパスワードの端末は利用者が `serk unlock` を流す |
| `サーバでアカウントを確かめられないので、鍵を預けませんでした。サーバの serk を更新してください` | サーバが、アカウントの ID を返さない古い版。鍵は預けていない。サーバの管理者に更新を頼み、済んだら流し直す |
| `アカウントを確かめられないので、鍵を預けませんでした。サーバへの接続を確かめてください` | サーバに届いていない。オフラインでは預け直せないので、つながってから同じコマンドを流し直す |
| `アカウントの ID を確かめていません` | エージェントが `serk sync` を流してから、同じコマンドを流し直す |
| `拡張に渡せる鍵がありません。…` | `serk agent extension-vaults --add` の前に、その Vault の鍵を預け直す（[10-2](#10-2-更新のあとに-1-回だけすることwindows-hello-を使う-wsl) の 2） |
| `高機密の Vault はブラウザ拡張に出せません` | 設定どおりの動き。このために毎回の承認を外さない |
| 拡張に `拡張に出す Vault がありません。…` | このサーバとアカウントに許可した Vault が無い（更新の直後は必ずこうなる）。［キャンセルしてログアウト］は押さずに、10-2 の 2〜5 を行う。済むと、ログインしたまま表示が消える。ログインの画面で出たときも同じ。許可してあるのに出るなら、拡張に入れた URL が CLI の `origin`（`serk status --json`）と違う |
| 拡張に `常駐エージェントの鍵が古いか、CLI とサーバの URL が違う Vault があります。…` | 鍵の預け直しが済んでいないか、CLI と拡張でサーバの URL が違う。エージェントが `serk status --json` の `undeposited_vaults` と `origin` を見て、拡張で使う Vault が残っていれば預け直し、URL が違えば、CLI と同じ URL で拡張にログインし直してもらう |
| 拡張に `常駐エージェントを更新してください。` | Windows の serk が拡張より古い。利用者に `serk-setup-<版>.exe` で入れ直してもらう。拡張のログインは残る |
| 拡張に `サーバの版が古くなっています。管理者に確かめてください。` | サーバが、アカウントの ID を返さない古い版。サーバの管理者に更新を頼む。ログインし直しても直らない |
| 更新のあと、拡張に `常駐エージェントの応答を待てませんでした。…` か `常駐エージェントに接続できません。…` | 拡張が Windows の serk より古いと、この表示になる。先に拡張の版を見て、古ければ更新してもらう。同じ版なら、`serk agent status` でサービスが動いているかを見る |
| `この操作（書き込む前の鍵の確認）に対応していません` | Windows のサービス（serk-win-agent.exe）が古い。値は送られていない。利用者に、CLI と同じ版の `serk-setup-<版>.exe` で入れ直してもらう（預けた鍵は残る） |
| `この Vault の鍵は WebUI から預けられません` | 利用者に WebUI で鍵をローテーションしてもらい、`serk agent deposit-vault <Vault ID>` を流し直す |
| `先に serk agent migrate で…` | エージェントが `serk agent migrate` を流す（パスワードを聞かれたら、利用者の端末で流してもらう） |
| `Vault … はサーバに作成済みです。ログアウトしていれば…` | Vault の作成の途中で止まった。Vault はサーバにできているので、別の名前で作り直さない。作成のあいだに `serk logout` か `serk purge` をしていたら、預けかけた鍵は CLI が消している（消せなかったときは、下の `ログアウトのあとに…` も出る）。ログインし直し（[6-b](#6-b-ログインと解錠)）、表示の `serk agent deposit-vault <Vault ID>` を流して、利用者が WebUI と Windows Hello で承認する。ログインしたままなら、同じ名前と説明で `serk vault create <名前> --require-windows-hello` を流し直す |
| `Vault … は作成後に編集されました` | 作成が終わる前に、WebUI などで Vault が編集された。表示の `serk agent deposit-vault <Vault ID>` をエージェントが流し、利用者が WebUI と Windows Hello で承認する |
| `サーバの署名鍵一覧（版 …）が、この端末の確認値（版 …）より古くなっています`・`…と一致しません`・`…この端末で失効を確認した署名鍵が、失効になっていません` | サーバをバックアップから復元したか、サーバが古い状態を見せている。`serk purge` は流さない。利用者に復元したかを確かめ、[サーバを復元したあとに失効し直す](creator-key-revocation.md#サーバを復元したあとに失効し直す) に進む |
| `user モードのエージェントに、端末鍵などが残っています`・`…鍵が残っている可能性があります`（`serk logout` か `serk purge` のあと） | 利用者に伝え、表示の `serk agent forget <識別子> --user-mode` を流してよいかを確かめてから流す。利用者が Windows Hello で承認する |
| `Windows のサービスに、端末鍵などが残っています`（同上） | サービスがロック中にログアウトしたので、鍵の一部が残った。利用者に伝え、表示の順にコマンドを流してもらう。`serk purge` のあとの `serk login` には `--server <サーバの URL>` が要る。アカウントを削除したあとは、ほかのアカウントでのログインでもよい |
| `ログアウトのあとに預けた鍵が残っている可能性があります` | 鍵を預けている途中にログアウトしたが、預けた鍵を消せなかった。利用者に伝え、表示のコマンド（`serk logout` か `serk agent forget <識別子>`）を流してよいかを確かめてから流す |
| `サーバの公開鍵ラップによる Vault 作成が無効です`・`Windows Hello による Vault の作成を利用できません` | サーバの `SERK_PUBLIC_VAULT_WRAP` が無効（既定）か、作成用の公開鍵の登録が無い。[7](#7-vault-を作る) のとおり、WebUI で作ってから鍵を預ける。サーバの管理者が設定を有効にすれば CLI から作れる |
| `この Vault の操作は WebUI で行ってください` | `serk login --approval` でログインした端末で、マスターパスワードが要る操作を流した。鍵のローテーション（`serk vault rotate-key`）なら、利用者に WebUI で行ってもらい、終わったら `serk agent deposit-vault <Vault ID>` で鍵を預け直す。Vault の作成なら、`--require-windows-hello` を付けずに流している。ふつうの Vault は [7](#7-vault-を作る) の準備を済ませて `serk vault create <名前> --require-windows-hello` を流し、高機密の Vault と、作成に対応していないサーバでは、利用者に WebUI で作ってもらう |
| `Vault 作成用の公開鍵を serk account register-vault-creator で登録してください` | 7 の登録を行う（WebUI で承認） |
| `Vault … を作った署名鍵を、今の署名鍵一覧で確かめられません` | 別の端末が署名鍵を登録したか、失効させた。エージェントが `serk trust-creator-checkpoint --local` を流し、利用者が WebUI と Windows Hello で承認する。それでも同じ文が出たら、その Vault の署名鍵が失効している（[creator-key-revocation.md](creator-key-revocation.md)） |
| `鍵を預けるあいだに、ほかの serk が端末の設定を変えた` | 鍵の預け直しと、ほかの `serk` の操作が重なった。前の状態は残っているので、ほかの操作が終わってから、同じコマンドを流し直す |
| `このサーバのアカウントが、前にログインしたものと違います（アカウントの ID が変わりました）` | 同じメールアドレスでも、サーバの側が別のアカウントになっている。エージェントの判断でログインし直さず、まず利用者に、アカウントを作り直したかを聞く。作り直したのなら、もう一度 `serk login` する（流し方は [6-b](#6-b-ログインと解錠)）。預けた前のアカウントの鍵は引き継がないので、使う Vault の鍵を預け直す。心当たりが無ければ、ログインし直す前に、サーバの管理者に確かめてもらう |
| `ロックされています。serk unlock を実行してください` | 解錠が切れた。WSL の常駐エージェントはエージェントが `serk unlock`、Linux と `--no-agent` の WSL は利用者の端末で `serk unlock` を流してもらう |
| `カーネルの鍵束を使えません（この OS には対応していません）` | macOS か、WSL の無い Windows で CLI を流した。CLI はまだ使えない |
| `このサーバはアカウントの登録を受け付けていません` | サーバが登録を閉じている。サーバの管理者に頼む |
| `Windows の serk を更新してください` | Windows のサービス（serk-win-agent.exe）が、ペアリング・Vault の作成・鍵の預託の新しい形を知らない版。利用者に `serk-setup-<版>.exe` で入れ直してもらう |
| `ペアリングが中止されたか、期限が切れました。もう一度実行してください` | WebUI で取りやめたか、要求の期限（5 分）が切れた。もう一度 `serk agent pair-web` を流す |
| WebUI に `Chrome 拡張をインストールしてください` | Chrome 拡張が無い（またはこのページからつながらない）。入れてもらう |
| WebUI に `Chrome 拡張を更新してください` | Chrome 拡張が古い。更新してもらう |
| WebUI に `このサーバを Chrome 拡張に登録してください` | 拡張がこのサーバの origin の権限を持っていない。Chrome 拡張のアイコンを開き、ログイン画面で［このサーバを許可］を押してもらう（マスターパスワードでのログインは不要。#280） |
| `WebUI のペアリングは登録済みです` | もう登録済み。本当に更新が必要かを確かめ、利用者の了承を得てから `serk agent pair-web --replace` で更新する（6-c の確認） |
| `登録をやり直しました。続けて、次を行ってください。`（`serk agent pair-web --replace` のあと） | 案内の順に、公開鍵の登録と、挙がった Vault の鍵の預け直しを行う。利用者に心当たりのない登録を解除したのなら、預け直す前に、Vault ごとに `serk agent forget --vault <Vault ID>` で鍵を削除する |
| `別の端末で作った Vault なので、拡張機能では使えません` | CLI ではそのまま使える。拡張機能でも使いたいときは、利用者に WebUI で鍵をローテーションしてもらい、`serk agent deposit-vault <Vault ID>` で預け直す |
| `別の CLI の設定で預けた鍵が残っているので、拡張機能では使えません` | 同じ PC の別の状態のフォルダか、偽のペアリングで預けられた鍵が残っている。CLI ではそのまま使える。利用者にその設定を使っていないか確かめてから、案内の `serk agent forget <識別子>` を流す（その設定で預けた鍵はすべて消える）。それでも拡張機能で使えなければ、`serk agent deposit-vault <Vault ID>` をもう一度流し、出た理由に従う |
| `毎回の承認を設定している Vault なので、拡張機能では使えません` | 設定どおりの動きで、直すものは無い。CLI では、読むたびに Windows Hello で承認して使う。このために毎回の承認を外さない |
| `この Vault の復元できない鍵が残っているので、拡張機能では使えません` | CLI ではそのまま使える。拡張機能でも使いたいときは、利用者に伝えてから、エージェントが `serk agent forget --vault <Vault ID>` でその Vault の鍵を消し、`serk agent deposit-vault <Vault ID>` で預け直す |
| WebUI の預託の画面に `ブラウザ拡張：使用できません` | CLI で使うだけなら、そのまま預けてよい。理由は画面に出ないので、預けたあとに CLI が出す文で、上の行から選ぶ |
| `この Vault の鍵は、別の CLI の設定（識別子 …）で預け済みで、拡張機能に渡せる状態です` | 別の状態のフォルダが同じ Vault を使っている。その設定を使い続けるなら預けない。この設定に移すときだけ、案内の `serk agent forget <識別子>` を流す |
| `サーバの serk を更新してください` | サーバが、Windows Hello で作った Vault の預託に対応していない版。サーバの管理者に更新を頼む |
| `ペアリングの試行が多すぎます` | `pair_commit` の回数の上限（10 分に 5 回）。10 分ほど待ってからやり直す |
| サーバに届かない | `curl -fsS <URL>/api/v1/health` で確かめる。http の URL は、ループバックのときしか使えない |
