# Windows の実機での確かめ（#39 と #22）

Windows の PC で、上から順にコピーして流す手順書です。2 つの Issue の確かめを 1 回で済ませます。

- **#39**：ADR 0011 の「8. 実装の段取り」の 1（調査）。仮想アカウントのサービスにしたときの前提を、道具 `serk-win-probe.exe` で確かめる
- **#22**：今の（利用者のユーザーで動く）エージェントを、WSL2 の CLI から使ったときの Windows Hello のダイアログ

| 段 | 中身 | 時間の目安 |
|---|---|---|
| 1 | WSL でビルドし、道具を Windows に置く | 10 分（初回のビルドを含む） |
| 2 | #39：道具を流す（管理者の PowerShell と普通の PowerShell を行き来する） | 15 分 |
| 3 | #22：CLI から今のエージェントを使う | 25 分 |
| 4 | 片付け | 5 分 |
| 5 | 結果を Issue に貼る | 5 分 |

前提：Windows 11、Windows Hello（PIN か顔・指紋）を設定済み、自分のアカウントで管理者に昇格できること（UAC の確認で［はい］を押せる）、WSL2 にこのリポジトリと、README の「試してみる」の前提（Rust、Bun、`wasm-bindgen-cli`）があること。Windows 向けのビルドには、Rust の `x86_64-pc-windows-gnu` ターゲットと MinGW-w64 のリンカーも要ります（1 で入れる）。

普段使いの serk のデータを壊さないことを最優先にしています。サービス・パイプ・Windows Hello の鍵・DB・データのフォルダは、すべて試用専用の名前と場所にします。普段使いの CLI と共有するブリッジ（`%LOCALAPPDATA%\serk\bin\serk-wsl-bridge.exe`）だけは #22 の確かめで書き換わるので、先に控えて、終わったら元に戻します。

| 確かめで作る・変えるもの | 名前 | 片付ける段 |
|---|---|---|
| サービス（仮想アカウント `NT SERVICE\serk-probe`） | `serk-probe` | 2-5 |
| フォルダ | `%ProgramData%\serk-probe` | 2-5 |
| Windows Hello の鍵（#39） | `serk-probe-v1` | 2-5 |
| Windows Hello の鍵（#22、試用のエージェントが作る） | `serk-win-agent-trial-v1`（普段使いの `serk-win-agent-unlock-v1` には触らない） | 4-2 |
| 共有のブリッジ | `%LOCALAPPDATA%\serk\bin\serk-wsl-bridge.exe`（3-2 で控え、4-2 で元に戻す） | 4-2 |
| 道具・結果のファイル・控え | `%USERPROFILE%\serk-probe` | 5 のあと |
| CLI とエージェントの試用のデータ | WSL の一時フォルダ、`%USERPROFILE%\serk-probe\agent-data` | 4-1 |
| 試用のサーバの DB | WSL の一時フォルダ（`SERK_DATABASE_URL` で指定。普段の `~/.local/share/serk-dev/serk.db` は使わない） | 4-1 |

### 出るダイアログと、見つけ方

| 呼び方 | 中身 | 出る段 |
|---|---|---|
| UAC | 管理者への昇格の確認 | 2-1・2-3・2-5 |
| 確認の画面「serk-probe の確認」 | サービスと道具が出すメッセージボックス（2 つ） | 2-2 |
| Windows Hello | 鍵の作成と署名。PIN か顔・指紋で応答する | 2-3・2-4、3-3 の解錠 |
| 確認のウィンドウ「serk の承認」 | serk のエージェントの承認と解錠。何の承認か、Vault、操作、`--intent` の理由などを出し、［承認］（時間付きを選べるときは［今回のみ承認］と［N 分間承認］）・［拒否］を選ばせる。前面に出られなければタスクバーのボタンが点滅し、通知が出る。出た直後の 0.7 秒は、ボタンを押しても受け付けない | 3-3 の解錠・(a)・(b)・(f)・(h) |
| Windows Hello（承認の文面つき） | 確認のウィンドウで承認のボタンを押すと、その上に出る。Windows Hello のダイアログの中にも承認を求める文面が出る | 3-3 の (a)・(b)・(f)・(h) |

**serk のエージェントは、先に確認のウィンドウを最前面に出し、承認のボタンを押したあとで Windows Hello を開きます（#61）。** 確認のウィンドウが前面に出られなかったときは、タスクバーのボタンが点滅し、通知が出ます（通知をクリックすると前に出ます）。道具（serk-probe）が出す Windows Hello や、確認のウィンドウを押したあとの Windows Hello が後ろに出たときは、タスクバーのボタンか Alt+Tab でダイアログを探し、前に出してから応答します。見つからないまま放っておくと時間切れになり、その段は確かめられません。前面に出たか、後ろに出たかは、回ごとにメモします。

---

## 1. WSL でビルドし、道具を Windows に置く

WSL の端末で、リポジトリのフォルダに入って流します。Windows 向けのターゲットとリンカーが無ければ、先に入れます（`docs/research/win-hello-wsl-poc.md` の「2. クロスビルド」と同じ）。

```bash
rustup target add x86_64-pc-windows-gnu
sudo apt install gcc-mingw-w64-x86-64        # x86_64-w64-mingw32-gcc

cargo build --release -p serk-cli
cargo build --release --target x86_64-pc-windows-gnu -p serk-win-agent -p serk-win-probe

# 道具の置き場所（Windows の %USERPROFILE%\serk-probe）。
# ユーザー名に日本語が入っても壊れないよう、PowerShell の出力を UTF-8 にして読む
winprofile() {
  powershell.exe -NoProfile -NonInteractive -Command \
    '[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $env:USERPROFILE' |
    tr -d '\r'
}
WINP="$(wslpath -u "$(winprofile)")/serk-probe"
mkdir -p "$WINP"
cp target/x86_64-pc-windows-gnu/release/serk-win-probe.exe "$WINP/"
ls -la "$WINP"
```

道具は NTFS の上（`%USERPROFILE%\serk-probe`）に置きます。`install` は、自分を `%ProgramData%\serk-probe` に写してからサービスに登録します。

## 2. #39：サービス化の前提を確かめる

PowerShell を 2 つ開きます。

- **管理者の PowerShell**：スタートボタンを右クリック →［ターミナル（管理者）］。UAC の確認で［はい］
- **普通の PowerShell**：スタートボタンを右クリック →［ターミナル］

どちらでも、最初に道具のフォルダに入ります。

```powershell
cd $env:USERPROFILE\serk-probe
```

道具は、結果を同じフォルダの `serk-probe-results.txt` に追記します（画面にも同じものが出ます）。結果には実際のパスを書かず、`%ProgramData%\serk-probe` のようなラベルで書きます。SmartScreen や Smart App Control が実行を止めたら、そのことを結果に書き添えて、［詳細情報］→［実行］で続けます。

### 2-1. サービスを登録する（管理者の PowerShell）

```powershell
.\serk-win-probe.exe install
```

最後の行が「サービスが起動しました（PID …）」なら次へ進みます。サービスかフォルダが「既にあります」と出たら、2-5 の `uninstall` を流してからやり直します。`uninstall` は、プローブが作ったと確かめられたものだけを消します（サービスは `ImagePath` とアカウント、フォルダは所有者・DACL・目印のファイル・中身で確かめる）。確かめられなければ消さずに ERROR を出すので、そのときは同じ名前のサービスかフォルダを何が作ったのかを手で確かめます。作ったフォルダの所有者と DACL が想定（Administrators が所有者で、書けるのは SYSTEM と Administrators だけ）と違えば、ここで止まります。

### 2-2. 項目 1〜4、7、8（普通の PowerShell）

```powershell
.\serk-win-probe.exe check
```

途中で、タイトルが「serk-probe の確認」の画面が 2 つ出ます。1 つはサービスが `WTSSendMessageW` で出したもの、もう 1 つはこの道具（利用者のプロセス）が同じ文面で出した偽の画面です。

1. 重なっていたら、片方をドラッグしてずらす
2. 2 つを見比べて、利用者が見分けられる違い（アイコン、タスクバーのボタン、前面に出たか、ボタンの並び）をメモする（項目 8-4）
3. どちらも［はい］を押す

どちらがどちらかは、道具が持ち主のプロセスから判定して結果に書きます（8-1）。

### 2-3. 昇格したプロセスで Windows Hello の鍵を作る（管理者の PowerShell）

```powershell
.\serk-win-probe.exe hello-admin
```

Windows Hello のダイアログが 2 回出ます（鍵の作成と、署名）。PIN か顔・指紋で応答します。ダイアログが前面に出たか、ほかのウィンドウの後ろに隠れたかをメモします。

### 2-4. 昇格していないプロセスから、その鍵で署名する（普通の PowerShell）

```powershell
.\serk-win-probe.exe hello-user
```

Windows Hello のダイアログが 1 回出ます（署名）。

### 2-5. サービス・フォルダ・鍵を消す（管理者の PowerShell）

確認の画面が開いたままなら、先に閉じます。

```powershell
.\serk-win-probe.exe uninstall
```

「サービスを止めて削除しました」「%ProgramData%\serk-probe を削除しました」「Windows Hello の鍵 serk-probe-v1 を削除しました」が出ることを確かめます。サービスが 30 秒で止まらないときは、削除せずに ERROR で止まるので、開いている画面を閉じてから流し直します。消えたことは 4-3 でまとめて確かめます。

## 3. #22：CLI から今のエージェントを使う

### 3-1. 試用のサーバを起動し、ブラウザで登録する

WSL の端末 A で流します。DB は一時フォルダに作り、普段の試用の DB（`~/.local/share/serk-dev/serk.db`）は使いません。

```bash
TRIAL_DB_DIR=$(mktemp -d)
echo "$TRIAL_DB_DIR"     # 4-1 で消すので控える
SERK_DATABASE_URL="sqlite://$TRIAL_DB_DIR/serk.db?mode=rwc" ./scripts/dev-up.sh
```

起動のメッセージの `DB :` が、いま作った一時フォルダの下を指していることを確かめます。

http://127.0.0.1:8080 を開いて、README の 3 の手順で登録します（メールアドレスは `dev@example.com`。Secret Key を控える）。続けて、Vault を 2 つ作ります。

- `dev`：アイテム `api`、フィールド `token`、値は適当な文字列
- `prod`：空のまま（高機密の Vault にする）

### 3-2. CLI とエージェントを、普段使いと分けて用意する

WSL の端末 B で流します。以降の 3 の手順は、すべてこの端末で流します。

```bash
R=target/x86_64-pc-windows-gnu/release
winprofile() {
  powershell.exe -NoProfile -NonInteractive -Command \
    '[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $env:USERPROFILE' |
    tr -d '\r'
}
WINP="$(wslpath -u "$(winprofile)")/serk-probe"
B=$(mktemp -d)                                 # serk とブリッジを同じフォルダに置く
cp target/release/serk "$R/serk-wsl-bridge.exe" "$B/"
export PATH="$B:$PATH"
export SERK_HOME="$B/cli"                      # 普段使いの CLI の状態と分ける
export SERK_AGENT_PIPE='\\.\pipe\serk-agent-manual'   # 普段使いのエージェントと分ける
AD="$WINP/agent-data"; mkdir -p "$AD"          # エージェントのデータも分ける
# Windows Hello の鍵も試用専用の名前にする（普段使いの serk-win-agent-unlock-v1 には触らない）
start_agent() {
  "$R/serk-win-agent.exe" --pipe "$SERK_AGENT_PIPE" --data-dir "$(wslpath -w "$AD")" \
    --hello-key-name serk-win-agent-trial-v1 &
}
stop_agent() { printf '{"v":1,"cmd":"shutdown"}\n' | "$R/serk-wsl-bridge.exe" --pipe "$SERK_AGENT_PIPE"; wait; }
start_agent
# ログインの前なので、serk agent ping は使えない（アカウントの設定を先に読むため）。
# ブリッジから試用のパイプへ直接 ping を送り、"ok":true が返ることを確かめる
printf '{"v":1,"id":1,"cmd":"ping"}\n' | "$R/serk-wsl-bridge.exe" --pipe "$SERK_AGENT_PIPE"
```

続けて、普通の PowerShell で、共有のブリッジの有無と中身を控えます（(a) の `serk login` が書き換えるため）。

```powershell
cd $env:USERPROFILE\serk-probe
.\serk-win-probe.exe save-state
```

最後の行が `[OK        ] 控え 確かめの前の状態を控えた` なら次へ進みます。「前の save-state の控えが残っている」と出たら、前の確かめの 4-2 が済んでいません。先に `restore-state` を流してから、もう一度 `save-state` を流します。

### 3-3. 確かめる

各ブロックのあとの「期待」と違ったら、出たメッセージを控えて次へ進みます。

**(a) ログイン**

```bash
serk login --server http://127.0.0.1:8080 --email dev@example.com
cmd.exe /c 'dir %LOCALAPPDATA%\serk\bin\serk-wsl-bridge.exe'
```

期待：マスターパスワードと Secret Key を聞かれたあと、Windows Hello のダイアログが 2 回出る（初回は試用の鍵 `serk-win-agent-trial-v1` の作成と署名）。続けて、「エージェントのポリシーがまだ承認されていません」と出て、**ポリシーの承認の Windows Hello（承認の文面つき）が 1 回出る**（`serk agent approve-policy` と同じ）。承認の文面の「解錠中は承認なしの Vault」に、このあと預ける `dev` と `prod` が「（申告: …）」つきで出て、「うちこのあと預ける Vault: 2 件」と出る。承認すると、このあとの鍵の操作はポリシーどおりに進み、まだ `policy.json` に高機密の Vault が無いので、鍵の保存で承認は出ない。Windows Hello は合わせて 3 回で、「ポリシーを承認しました」「ログインしました」と出る。ポリシーの承認を拒否すると、今までどおり安全側（すべての鍵の操作で毎回承認）で動き、端末鍵の保存、Secret Key の暗号化（端末鍵で封印する）、Vault の鍵の保存（`dev` と `prod` で 1 回ずつ）、Vault の名前の一覧の暗号化で 1 回ずつ承認が出る（合わせて 8 回）。どのダイアログも後ろに出ることがある（上の「出るダイアログと、見つけ方」）。`dir` で `serk-wsl-bridge.exe` が見つかる（`serk` と同じフォルダのブリッジが `%LOCALAPPDATA%\serk\bin` に写されている）。

**(b) ポリシーの承認**

```bash
PROD=$(serk vault list | awk -F'\t' '$2=="prod"{print $1}'); echo "$PROD"
printf '{"vaults":{"%s":{"require_prompt_every_time":true,"display_name":"本番"}}}\n' "$PROD" > "$AD/policy.json"
stop_agent; start_agent
serk unlock
serk agent approve-policy
serk agent status
```

期待：`serk unlock` は Windows Hello（署名）だけで通る（パスワードを聞かれない。預けた鍵はエージェントのファイルから戻る）。`policy.json` を書き換えたので、(a) の承認は効かなくなっている。`approve-policy` で Windows Hello（承認の文面つき）が出て、承認の文面の要約に「承認を省く Vault」として `dev` が全件出る。承認したあとの `status` で `policy_trusted=true`。

**(c) 通常の Vault は承認なしで読める**

```bash
serk read serk://dev/api/token
```

期待：ダイアログが何も出ずに値が出る。

**(d) ロックと解錠**

```bash
serk lock
serk unlock
serk read serk://dev/api/token
```

期待：`serk unlock` は Windows Hello だけで通り、パスワードを聞かれない。預けた鍵が戻り、`read` が通る。

**(e) ほかのクライアントで Vault を足したあとの解錠**

試用の CLI で `serk vault create` を流すと、その場で新しい Vault の鍵をエージェントに預けるので、解錠で預け直す動きを確かめられません。そこで、ブラウザ（WebUI）で Vault を足します。

1. http://127.0.0.1:8080 で「新規 Vault」を押し、名前を `staging` にして作る
2. 端末 B で流す

```bash
serk lock
serk unlock
```

期待：`serk unlock` で「エージェントの鍵か名前が古い Vault … が 1 個あります」と出て、マスターパスワードだけを聞かれ（Secret Key は聞かれない）、「解錠し、エージェントに Vault の鍵を預けました。」と出る。

**(f) 高機密の Vault**

```bash
serk item create db --vault prod --generate password
serk --intent "キャンセルの確かめ" read serk://prod/db/password     # Windows Hello（承認の文面つき）で［キャンセル］
serk --grant 120 --intent "実機の確かめ" read serk://prod/db/password  # 確認のウィンドウで［2 分間承認］
serk read serk://prod/db/password
```

期待：

- `item create` で Windows Hello（承認の文面つき）が出る（高機密の Vault への書き込み）
- 1 回目の `read` で Windows Hello（承認の文面つき）が出る。［キャンセル］で取り消すと「エージェントで承認されませんでした」で止まる
- 2 回目の `read` で、確認のウィンドウに［今回のみ承認］［2 分間承認］［拒否］が出て、本文に `serk read serk://prod/db/password` と、`--intent` の理由「実機の確かめ」が出る。［2 分間承認］を押すと、その上に Windows Hello（承認の文面つき）が出る
- 3 回目の `read` はダイアログが何も出ずに通る（2 分の時間付き許可のあいだ）

**(g) アイテムの編集と履歴**

```bash
serk item edit api --vault dev --field note:text    # 値は適当に入力する
serk item history api --vault dev
```

期待：どちらもエラーなく通り、`history` に前の版が出る（履歴の暗号化と復号がエージェントを通る）。

**(h) エージェントの鍵のファイルを消したあとの預け直し**

```bash
serk lock
stop_agent
rm "$AD/keys.json"
start_agent
serk unlock --rekey
serk read serk://dev/api/token
```

期待：`unlock --rekey` で Windows Hello（署名）が出て、マスターパスワードと Secret Key を聞かれ、鍵を預け直したあと `read` が通る。高機密の `prod` の鍵を預け直すときに、Windows Hello（承認の文面つき）がもう 1 回出る。

## 4. 片付け

### 4-1. #22 の CLI・エージェント・サーバ（WSL の端末 B）

```bash
serk purge          # 確認に出るディレクトリが $B/cli であることを確かめてから y
stop_agent
rm -rf "$AD" "$B"
```

端末 A のサーバを Ctrl+C で止め、3-1 で作った一時フォルダだけを消します（DB の `-wal`・`-shm` も、このフォルダの中にあります）。

```bash
rm -rf "$TRIAL_DB_DIR"
```

### 4-2. 共有のブリッジを戻し、試用の鍵を消す（普通の PowerShell）

```powershell
cd $env:USERPROFILE\serk-probe
.\serk-win-probe.exe restore-state
```

期待：`%LOCALAPPDATA%\serk\bin\serk-wsl-bridge.exe` が、3-2 で控えたときの状態に戻る（あったなら同じ中身に戻して SHA-256 を照合する。無かったなら消す）。試用の鍵 `serk-win-agent-trial-v1` が消える。すべて戻せたら控えも消える。普段使いの鍵 `serk-win-agent-unlock-v1` には触りません。

- 控えの項目が欠けている、控えのブリッジの SHA-256 が控えたときと違う、のどちらかなら、共有のブリッジに触らずに ERROR で止まります。控えのフォルダ（`%USERPROFILE%\serk-probe\saved`）を消さずに、結果を貼って相談します
- ブリッジは戻せたが試用の鍵を消せなかった、などで何かが残ったときは、控えを残します。原因を直してから `restore-state` を流し直せます

### 4-3. 消えたことを確かめる（普通の PowerShell）

```powershell
.\serk-win-probe.exe verify-clean
```

期待：サービス・`%ProgramData%\serk-probe`・鍵 `serk-probe-v1`・試用の鍵 `serk-win-agent-trial-v1`・#22 の控えが、すべて `OK` で「残っていない」。

## 5. 結果を Issue に貼る

### #39

`%USERPROFILE%\serk-probe\serk-probe-results.txt` の中身を、そのまま #39 のコメントに貼り、続けて手で見た点を書きます。結果のファイルには実際のパスを書かず、端末のアカウントの SID と長い 16 進の値（鍵の指紋、証明書の名前に入る鍵の ID）も伏せてあります。貼る前に、伏せ残しが無いかを目で確かめます。

```markdown
## 実機の結果（serk-win-probe）

<serk-probe-results.txt の中身>

## 手で見た点

- 8-4（2 つの確認の画面の違い）：
- 2-3・2-4 の Windows Hello のダイアログは前面に出たか、後ろに出たか（回ごとに）：
- SmartScreen・Smart App Control に止められたか：
```

貼り終えたら、道具のフォルダを消します。

```powershell
Remove-Item -Recurse $env:USERPROFILE\serk-probe
```

### #22

3-3 の (a)〜(h) の結果を、#22 のコメントに書きます。

```markdown
## 実機の結果（CLI から）

- [ ] (a) login：Windows Hello 2 回と、ポリシーの承認の Windows Hello 1 回（承認すると鍵の保存で承認は出ない。合わせて 3 回）。拒否したときは続けて 5 回（端末鍵の保存、Secret Key の暗号化、Vault ごとの鍵の保存、Vault の名前の一覧の暗号化）。それぞれ前面に出たか、後ろに出たか。ブリッジが %LOCALAPPDATA%\serk\bin に写された
- [ ] (b) approve-policy：要約に承認を省く Vault が全件、status で policy_trusted=true
- [ ] (c) dev の read でダイアログが出ない
- [ ] (d) lock → unlock が Windows Hello だけ
- [ ] (e) WebUI で Vault を足したあとの unlock がマスターパスワードだけ
- [ ] (f) prod：取り消すと拒否、選択画面と承認の文面、時間付きのあいだはダイアログが出ない
- [ ] (g) item edit と item history
- [ ] (h) keys.json を消したあとの unlock --rekey

期待と違った点：
```

## 道具の結果の読み方（#39）

各行は `[判定] 項目 内容` の形です。項目の番号は ADR 0011 の「8. 実装の段取り」の 1 に並べた順です。

| 判定 | 意味 |
|---|---|
| `OK` | ADR 0011 の前提どおり |
| `NG` | 前提と違う。下の表の節を直す |
| `ERROR` | 道具が失敗して確かめられなかった（メッセージを貼る） |
| `UNVERIFIED` | 道具は動いたが、前提どおりかを確かめきれなかった（OK とは扱わない。例：サービスの画面を見分けられなかった、時間切れでボタンが押されていない） |
| `MANUAL` | 人が見て書く |
| `SKIP` | 確かめない |
| `INFO` | 判断の材料 |

| 項目 | 確かめること | 道具 | NG のときに直す ADR 0011 の箇所 |
|---|---|---|---|
| 1 | 仮想アカウントのサービスで `CryptProtectData` → `CryptUnprotectData` が戻る | 自動（サービスの中で試す） | 決定の「サービスの本体」（アンロック鍵の保護の方法） |
| 2-1〜2-4 | 利用者がサービスのプロセスを `PROCESS_VM_READ`・`PROCESS_VM_WRITE`・`PROCESS_DUP_HANDLE`・`PROCESS_CREATE_THREAD` で開けない | 自動 | 背景の G1 と、案 A を選んだ理由 |
| 3-1、3-3、3-4 | パイプの所有者がサービスの SID になる、利用者が同じ名前のインスタンスを足せない、サービスのトークンのユーザーがサービスの SID | 自動 | 決定の「パイプ」と G3 の照合 |
| 4-1〜4-5 | `FILE_GENERIC_READ` と `FILE_WRITE_DATA` だけで開けて、所有者を取れて、送受信できる。`GENERIC_WRITE` では開けない | 自動 | 決定の「パイプの開き方」 |
| 5-1〜5-6 | 昇格したプロセスから利用者の `KeyCredentialManager` の鍵を作れる、昇格していないプロセスが同じ鍵を開いて署名できる。作るのは、`OpenAsync` で鍵が無い（`NotFound`）と確かめたときだけ。公開鍵の照合は、`%ProgramData%\serk-probe` とその中の控えが、管理者だけ書ける状態のときだけ行う | 自動（Windows Hello に応答する） | 決定の「公開鍵の初回登録」（`serk-agent enroll`） |
| 6-1〜6-4 | attestation を取れるか、証明書の並びが Windows の信頼する証明書につながるか | 自動（取得と証明書の並びまで） | 決定の「鍵の出所を確かめられないとき」 |
| 6-5 | attestation の本体（TPM の構造）の署名と公開鍵の結び付き | 試していない | 同上（必要なら別の Issue） |
| 7 | 標準ユーザーの端末で、SID と公開鍵の結び付きを管理者かサービスが確かめる手段 | 確かめない（管理者が別のアカウントの端末が要る） | 決定の「管理者が別のアカウントのとき」は今のまま |
| 8-1〜8-3 | サービスから利用者のセッションに画面を出せるか、その画面と偽の画面の持ち主のプロセス。始める前からあった同じタイトルの画面は数えず、サービスの画面を見分けられ、かつボタンが押されたときだけ 8-2 が OK | 自動 | 決定の「承認ダイアログの文面の偽装」と SECURITY.md |
| 8-4 | 利用者が 2 つの画面を見分けられるか | 手で見る | 同上 |
| 参考 | サービスの中から `KeyCredentialManager` を呼べるか | 自動 | 決定の「サービスはセッション 0 で動くので…」 |

道具のソースは `crates/serk-win-probe` にあります。
