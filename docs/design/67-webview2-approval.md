# 承認と解錠の画面を WebView2 にする設計（#67）

- 状態: 設計（実装前）
- 日付: 2026-12-09
- 関係する Issue: #67（この設計）、#92（UI の技術スタックの決定の 6）、#61・#88（前に出す仕組みと、押し続けたキーの扱い）、#41（承認ヘルパー）、#44（インストーラー）
- 関係する ADR: [0002](../adr/0002-architecture-and-tech-stack.md)、[0004](../adr/0004-windows-hello-wsl-ipc-and-approval.md)、[0011](../adr/0011-isolate-win-agent-from-same-user-code.md)

**結論：確認のウィンドウは、今の Win32 の窓（前面に出す仕組み・時間切れ・Windows Hello の親）をそのまま残し、その中身だけを WebView2 で描く。Rust からは `webview2-com` 0.39 を使い、ローダー（`WebView2Loader.dll`）は画面を出すときだけ実行ファイルと同じフォルダから動的に読み込む。WebView2 の実行環境が無い・壊れているときは、今の TaskDialog に戻す。承認の結果・時間切れ・既定の拒否は Rust の側の状態で決め、画面（HTML）からは「どのボタンが押されたか」だけを受け取る。**

## 1. 範囲

この文書で決めること：

- Rust から WebView2 を使う crate と、ローダーの読み込み方
- 画面のビルドと、実行ファイルへの埋め込み方。外の物を読まないための設定
- 画面と Rust のやりとり（メッセージの形と、Rust の側の状態）
- 今の確認のウィンドウが持つ守り（前に出す、時間切れ、既定の［拒否］、押し続けたキー）を、WebView2 でどう保つか
- WebView2 の実行環境が無い・壊れているときの扱い
- 配布物の大きさ、インストーラー（#44）、import の検査（`scripts/check-win-imports.sh`）への影響
- 実装の段取り（PR の分け方）と、ADR 0002・0011 で改める点

この文書で決めないこと：画面の見た目そのもの（色・余白・文字組み）。#92 の 2（ブランドの見た目）と、WebUI の部品（#93）の作業で決める。

## 2. 今の作り

確認のウィンドウは `crates/serk-win-agent/src/win/confirm.rs` の `confirm()` で、TaskDialog（comctl32 v6）を使う。呼び出し元は 3 つある。

| 呼び出し元 | 実行ファイル | 使う場面 |
|---|---|---|
| `win/platform.rs`（`confirm_then`） | `serk-win-agent.exe`（user モード） | 解錠と、高機密の Vault の承認 |
| `win/approver.rs`（`approve`） | `serk-approver.exe`（サービスモードの承認ヘルパー） | サービスが返した承認の要求への署名 |
| `win/selftest.rs`（`sign_confirmed`） | `serk-win-agent.exe selftest`（`dev-tools` のときだけ） | 実機の確かめ |

`confirm()` が持っている性質を、WebView2 にしても変えずに保つ。以降の節では、この番号で指す。

| # | 性質 | 今の実装 |
|---|---|---|
| K1 | 出したときに、z 順の一番上に置いて前面に出す。出られなければ、タスクバーのボタンの点滅と通知で知らせる。通知のクリックで前面に出す | `attention.rs` の `Attention::attach` |
| K2 | 承認のボタンを押したあと、確認のウィンドウを親にして Windows Hello を開く。Windows Hello のあいだは窓を閉じず、ボタンを押せなくし、最前面の指定を外す | `confirm.rs` の `TDN_BUTTON_CLICKED`、`hello.rs` |
| K3 | `TIMEOUT`（`CONFIRM_TIMEOUT_SECS` = 120 秒）のあいだ押されなければ、拒否（`timeout`）として閉じる。時間切れのあとに処理されたクリックでは、本人確認を始めない | `TDN_TIMER`、`created` |
| K4 | 既定のボタンは［拒否］。窓を閉じる・Esc は拒否（`canceled`） | `nDefaultButton: ID_DENY`、`TDF_ALLOW_DIALOG_CANCELLATION` |
| K5 | 出た直後と、キーボードや切り替えで前面になった直後の `INPUT_GUARD`（700 ms）は、ボタンを受け付けない。マウスのクリックで前面にしたときは始め直さない | `Attention::input_guarded`、`WM_ACTIVATE` のサブクラス |
| K6 | ほかのアプリで押し続けていた Enter・Esc・スペースのリピートと離した入力を捨てる。受け付ける時間になってから、確認のウィンドウで押し直したキーだけを通す（#88） | `WH_GETMESSAGE` のフック（`filter_keys`） |
| K7 | 本人確認の関数は別のスレッドで走らせ、窓のスレッドはメッセージを回し続ける（親のスレッドが止まると Windows Hello が応答しなくなる） | `thread::Builder::spawn` |
| K8 | 承認の中身と Windows Hello の種類を知らない。文面は `ConfirmText`、本人確認は呼び出し側が関数で渡す | `confirm<T, F>(text, verify)` |

## 3. Rust から WebView2 を使う crate

### 3-1. 候補

crates.io と GitHub の公開情報（2026-12-09 時点）で比べた。OSS の比較の道具で、リポジトリの活動・ライセンス・既知の脆弱性・install hook の有無も見た。

| 候補 | 版（最新の公開日） | ダウンロード | ライセンス | 中身 | 評価 |
|---|---|---|---|---|---|
| `webview2-com`（＋ `webview2-com-sys`） | 0.39.1（2026-03-11） | 約 3,600 万 | MIT | WebView2 の COM の型（`windows-bindgen` で SDK の winmd から生成）と、イベントのハンドラーを Rust のクロージャで書くための部品だけ。窓は作らない | **採る** |
| `wry` | 0.58.2（2026-11-26） | 約 5,700 万 | Apache-2.0 / MIT | Tauri の WebView の層。Windows では中で `webview2-com` を使う。窓の層（`tao` など）とつなぐ前提で、依存が多い | 採らない |
| `webview2` | 0.1.4（2021-10-20） | 約 14 万 | MIT | 古い手書きの型。4 年以上更新が無い | 採らない |
| 自分で `windows-bindgen` から型を作る | — | — | — | SDK の winmd から、使うインターフェースだけを生成する | 予備（3-3） |

既知の脆弱性の報告は、どの候補にも無かった。`webview2-com` には install hook も無い。

### 3-2. 決定：`webview2-com` 0.39 を使う

- 窓は自分で作る（K1・K2 を今のまま保つため）。`wry` は窓の層まで持ち込むので、K1・K2 の作りを `wry` の作りに合わせ直すことになる。使うのは WebView2 の COM の型とハンドラーだけなので、その部分だけを持つ `webview2-com` が合う
- `webview2-com` 0.39 は `windows` 0.62 に依存する。serk は `windows` 0.101 を使っているので、**`windows` と `windows-core` が 2 つの版で入る**。ビルドの時間と実行ファイルの大きさが増える（11 で見込みを書く）。2 つの版の `HWND` は別の型なので、境目では生のポインタで渡す（`webview2` のモジュールの中に閉じ込める）
- `webview2-com` が新しい `windows` に上がったら、合わせて版をそろえる。上がらないまま、2 つの版の重さが問題になったら、3-3 の予備に移る

### 3-3. ローダーの読み込み方

`webview2-com-sys` は、Microsoft の WebView2 SDK のローダー（`WebView2Loader.dll` と静的ライブラリ）を crate の中に同梱している。リンクのしかたは target で分かれる。

- MSVC：`WebView2LoaderStatic.lib` を静的にリンクする
- GNU（serk の配布物。`x86_64-pc-windows-gnu`）：`WebView2Loader.dll` を import する

serk の配布物は GNU でクロスビルドしている（`release.yml`）。そのまま使うと、`serk-win-agent.exe` と `serk-approver.exe` の import に `WebView2Loader.dll` が入る。`serk-win-agent.exe` はサービス（仮想アカウント）としても動くので、画面を出さないサービスのプロセスにまで、起動のときにローダーが読み込まれてしまう。

そこで、**ローダーは画面を出すときだけ、動的に読み込む。**

- 読み込むのは、自分の実行ファイルと同じフォルダの `WebView2Loader.dll` だけ。`GetModuleFileNameW` で得たフォルダからの絶対パスを `LoadLibraryExW` に渡し、`LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32` で、ローダーが読む DLL の探し場所も絞る。カレントディレクトリや `PATH` からは読まない
- `CreateCoreWebView2EnvironmentWithOptions` は `GetProcAddress` で取り、`webview2-com-sys` の関数（import を作るもの）は呼ばない
- **PR 1 で、import の一覧に `WebView2Loader.dll` が無いことを確かめる**（11-3）。`webview2-com-sys` の関数を呼ばなくても、`#[link]` の指定だけで import が作られるなら、`webview2-com-sys` を使わず、3-1 の予備（使うインターフェースだけを `windows-bindgen` で生成する）に切り替える。そのときは `windows` の版の重複も消える

ローダーを使わずに、実行環境の内部の関数を直接呼ぶ方法（ほかの言語の WebView2 の包みで使われている）は採らない。文書化されていない関数なので、実行環境の更新で動かなくなっても気づけない。

## 4. 画面の構成

```
確認の窓（Win32 のトップレベルの窓。serk のプロセスが作る）
 ├─ K1：Attention::attach（最前面・前面・点滅・通知）
 ├─ K2：Windows Hello の親（RequestVerificationForWindowAsync / RequestSignAsync の HWND）
 ├─ K3・K5：時間切れのタイマー、WM_ACTIVATE
 └─ WebView2 のコントローラー（子。描画は msedgewebview2.exe のプロセス）
      └─ 埋め込んだ画面（React・shadcn-m3e）
```

- 確認の窓は、今の TaskDialog と同じく、親を持たないトップレベルの窓にする（タスクバーにボタンが出る。前面に出られないときに点滅させる）
- 窓のクラス・窓のプロシージャは serk が持つ。`Attention` は今のサブクラスの作りのまま使える（自分の窓にもサブクラスは付けられる）
- タイトルバーは標準のものを使う。Windows 11 では、`DwmSetWindowAttribute` で背景を Mica（`DWMWA_SYSTEMBACKDROP_TYPE`）にし、ダークモードのときは `DWMWA_USE_IMMERSIVE_DARK_MODE` を入れる。WebView2 の背景は透明（`ICoreWebView2Controller2::put_DefaultBackgroundColor` の alpha を 0）にし、Mica を透かす。角丸は Windows 11 の既定のまま
- DPI は、マニフェストの PerMonitorV2 のまま。`WM_DPICHANGED` で窓の大きさを変え、コントローラーの `put_Bounds` を合わせる

### 4-1. 出す順番

WebView2 の環境とコントローラーを作るのは非同期で、実行環境のプロセスが起動するまで数百 ms かかる。前に出す権利（`AllowSetForegroundWindow` で分けてもらったもの）は、そのあいだに利用者がほかの操作をすると失われる。そこで、窓を先に出す。

1. 確認の窓を作って表示し、`Attention::attach` を呼ぶ（今と同じ時点で前面に出す）。K3 の時間もここから数える。中身は窓の背景（Mica か、テーマの背景色）だけ
2. WebView2 の環境とコントローラーを作り、埋め込んだ画面を読み込む
3. 画面が `ready` を送ってきたら、Rust は文面（`show`）を送り、`INPUT_GUARD` を始め直す（K5。読み込むあいだに押されたキーで押されないように）。WebView2 にフォーカスを移す（`MoveFocus(PROGRAMMATIC)`）
4. 5 秒たっても `ready` が来なければ、WebView2 が壊れているとみなして TaskDialog に戻す（10）

## 5. 画面の作り方（ビルドと埋め込み）

### 5-1. ビルド

- WebUI と同じ `web/` のパッケージに、別の入口（`web/approval.html` と `web/src/approval/`）を足し、Vite の設定を分けてビルドする（例：`bun run build:approval`、出力は `web/dist-approval/`）。WebUI と同じ React・Tailwind CSS・shadcn-m3e の部品を import する
- 承認の画面は `serk-wasm` を import しない（暗号を扱わない）。ESLint の `no-restricted-imports` で、`web/src/approval/` から `wasm`・`api`・`vault` を読めないようにする
- フォントは、WebUI・拡張と共通の LINE Seed JP と Spline Sans Mono を同梱する（#414。`web/src/brand/fonts.css`）。5-3 の CSP で外のフォントは読めないので、WOFF2 のファイルを HTML・JS・CSS と同じく実行ファイルに埋め込む（合わせて約 3 MB）。`build.rs` の `mime_of` に `woff2` が要る。どちらの書体にも無い文字は、Windows のフォント（`"BIZ UDPGothic"` など）で出す
- 出力は、ハッシュの付いた JS・CSS と HTML の数ファイルにする。1 ファイルにまとめる plugin は足さない
- 入口の HTML は、Vite の出力では `approval.html` という名前になる。埋め込むときもこの名前のまま使い、配るパス（`https://approval.serk.invalid/approval.html`）と、WebView2 で最初に開く URL を、`build.rs` が書く同じ定数から取る。`index.html` に名前を変えるなどの読み替えはしない

### 5-2. 埋め込み

- `serk-win-agent` の `build.rs` が、`web/dist-approval/` のファイルを `include_bytes!` する Rust のコード（パスと MIME と中身の表）を `OUT_DIR` に書く。埋め込むファイルの一覧は、ビルドの出力の `web/dist-approval/.vite/manifest.json`（Vite の `build.manifest: true` の出力先）から読む。このマニフェストの HTML の入口の項目（`file`）は、HTML そのものではなく生成された JS を指すので、**入口の `approval.html` はマニフェストとは別に、出力のフォルダから直接足す**。足したあと、`approval.html` が一覧にあること、マニフェストの `file`・`css`・`assets` が指すファイルがすべて出力のフォルダにあることを確かめる
- 画面を埋め込むかは、cargo の feature `webview-ui` で切り替える。feature が無いビルド（Linux の CI の clippy とテスト、`web/` をビルドしていない手元）では、確認の窓は TaskDialog だけを使う。PR 4 で、配布物のビルド（`release.yml` の `windows-exe`）を feature 付きにし、その前に `bun install --frozen-lockfile` と `bun run build:approval` を流す
- feature が有るのに `web/dist-approval/` が無い、または入口の `approval.html` が埋め込む一覧に無ければ、`build.rs` を失敗させる（画面の無い配布物を作らない）

### 5-3. 外の物を読まない守り

画面は、架空のオリジン `https://approval.serk.invalid/` から配る（`.invalid` は名前解決されない予約の TLD）。

| 守り | 設定 |
|---|---|
| 埋め込んだファイルだけを返す | `AddWebResourceRequestedFilter("*", ALL)` ですべての要求を `WebResourceRequested` で受け、`https://approval.serk.invalid/` の埋め込んだパスには埋め込んだ中身を、それ以外には 403 を返す（ネットワークには出さない） |
| CSP | 返すすべての応答に `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; frame-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` を付ける。インラインのスクリプトとスタイルを使わない（Vite のビルドの出力で確かめる） |
| ナビゲーションの禁止 | `NavigationStarting` と `FrameNavigationStarting` で、最初の 1 回（`https://approval.serk.invalid/approval.html`。5-1 の定数）のあとのナビゲーションをすべて取り消す（`put_Cancel(TRUE)`）。`NewWindowRequested` は `put_Handled(TRUE)` にして新しい窓を開かない |
| ダウンロード・権限 | `DownloadStarting` は取り消す。`PermissionRequested` はすべて `DENY` |
| DevTools など | `ICoreWebView2Settings` で、DevTools（`AreDevToolsEnabled`）、右クリックのメニュー（`AreDefaultContextMenusEnabled`）、`alert` などのダイアログ（`AreDefaultScriptDialogsEnabled`）、ステータスバー、ズーム、ホストのオブジェクト（`AreHostObjectsAllowed`）、ブラウザのショートカット（`AreBrowserAcceleratorKeysEnabled`。F5・Ctrl+P・F12 など）、自動入力とパスワードの保存、ピンチのズーム、スワイプのナビゲーションを切る。SmartScreen の確かめ（`IsReputationCheckingRequired`）も、外を読まないので切る |
| 拡張機能 | 環境のオプションで、ブラウザの拡張機能（`AreBrowserExtensionsEnabled`）を有効にしない（既定のまま） |
| ディスクに残さない | コントローラーは InPrivate（`ICoreWebView2ControllerOptions::put_IsInPrivateModeEnabled`）で作る。キャッシュ・Cookie・ストレージをディスクに書かない |
| ユーザーデータのフォルダ | `%LOCALAPPDATA%\serk\webview2\`。既定（実行ファイルと同じフォルダ）は `Program Files` の下で書けないので、必ず指定する。承認ヘルパーは利用者のユーザーで動くので、利用者のフォルダに作れる |

`WebMessageReceived` では、`get_Source` が `https://approval.serk.invalid/` で始まるときだけ受け取る（上の守りで、それ以外の文書は読み込まれないはずだが、念のため）。

## 6. 画面と Rust のやりとり

### 6-1. 渡すもの・渡さないもの

| 向き | 渡すもの | 渡さないもの |
|---|---|---|
| Rust → 画面 | 画面に出す文面（`ConfirmText` の見出し・本文の行・ボタンの名前）、状態（本人確認中・閉じる） | 鍵、署名、ノンス、正規化した要求、`choice` の値（`once`・`grant:900`）、シークレットの値 |
| 画面 → Rust | `ready`、押されたボタンの種類（`approve`・`timed`・`deny`） | — |

- 署名の対象（正規化した要求と `choice`）は、今と同じく Rust の側だけで組み立てる。画面が返すのはボタンの種類だけで、`timed` を `choice` に変えるのは `CheckedRequest::choice_and_message`（承認ヘルパー）と `confirm_then`（user モード）のまま
- **文面には、今の TaskDialog と同じく、Vault・アイテム・申告（`--intent`）の名前が入る。** 申告の名前は復号した値のことがあるので、`ConfirmText` は Rust の側で消去している（`Drop` で `zeroize`）。WebView2 では、この文面が描画のプロセス（`msedgewebview2.exe`、同じユーザー）のメモリに入り、そこでは消去できない。InPrivate なのでディスクには書かれない。ただし実行環境のプロセスが落ちたときのクラッシュダンプには入り得る（今の TaskDialog でも、serk のプロセスのダンプに入る点は同じ）。同じユーザーで動くコードからは守らない（ADR 0011 の 6）ので、守る範囲は変わらない
- **Rust の側で文面から作る一時のバッファも消去する。** `show` の JSON の文字列と、`PostWebMessageAsJson` に渡す UTF-16 のバッファは、どちらも `Zeroizing`（`Zeroizing<String>`・`Zeroizing<Vec<u16>>`）で持ち、渡し終えたら消す。JSON は `ConfirmText` の行を借用して組み立て、行ごとの `String` の写しを作らない（`serde_json::to_writer` で `Zeroizing<Vec<u8>>` に書く）。**書く途中でバッファが大きくなると、前の領域に文面が残る**（`Zeroizing` が消すのは最後の領域だけ）。そこで、JSON は書く前に上限の大きさ（文字列の JSON のエスケープで 1 文字が最大 6 バイトになるので、文面のバイト数の 6 倍と固定の部分）を `with_capacity` で取り、書き終えたら容量が変わっていないことを確かめる（変わっていたら送らずに TaskDialog に戻す）。UTF-16 のバッファも先に取ってから書く。大きさは「JSON のバイト数 + 1」（`PostWebMessageAsJson` に渡す終端の NUL の分）にする。文面が ASCII だけのときは、UTF-16 のコード単位の数が JSON のバイト数と同じになるので、終端の分を足しておかないと、NUL を足すときに領域を取り直し、前の領域に文面が残る。書き終えたら、JSON と同じく容量が変わっていないことを確かめる。`HSTRING` は消去できないので、この経路では使わない
- Windows Hello の呼び出し（`hello::consent`・`hello::sign`・`hello::key_credential_secret`）は、今と同じく Rust の本人確認の関数の中で行う。画面は Windows Hello に触れない

### 6-2. メッセージの形

`PostWebMessageAsJson` と `window.chrome.webview.postMessage` で、JSON を 1 件ずつ送る。

```jsonc
// Rust → 画面
{ "type": "show", "prompt": { … } }   // 中身は ConfirmText（crates/serk-win-agent/src/confirm_text.rs）の構造データ（#414）
{ "type": "guard", "gen": 3 }   // INPUT_GUARD を始めた。gen はガードの世代（7-1）
{ "type": "armed", "gen": 3 }   // INPUT_GUARD が明けた（7-1）
{ "type": "verifying" }   // 本人確認のあいだ。ボタンを押せなくし、ボタンの所に Windows Hello を待っていることを出す

// 画面 → Rust
{ "type": "ready" }
{ "type": "choose", "button": "approve" | "timed" | "deny", "gen": 3 }   // gen は押したときの armed の世代
```

- 中身は、Vault・確認コード・未確認の値・確認済みの値を分けた構造データで渡し、画面は文を読み取らない（#414。それまでは、本文を改行で分けた行の配列だった）。項目に過不足がある `show` は捨てる
- ［5 分間］などの許可する時間は、画面で選ぶ。承認のボタンを押したとき、選んでいれば `timed`、選んでいなければ `approve` を送る。既定は［今回のみ］で、`show` を受けるたびに戻す
- 形の違う JSON、知らない `type`・`button`、`timed` を出していないのに届いた `timed` は捨てる（拒否にもしない。窓を閉じるのは、Rust が拒否と決めたときだけ）

### 6-3. Rust の側の状態

承認・拒否・時間切れは、Rust の側の状態だけで決める。

```
Loading ──ready──▶ Shown ──choose(approve|timed)、ガード外、期限内──▶ Verifying ──本人確認の関数が戻る──▶ Closed(Approved)
   │                 │
   │                 ├─ProcessFailed（ブラウザか、メインフレームの描画のプロセス）──▶ FallingBack ──▶ TaskDialog に戻す（10）
   │                 ├─choose(deny)・窓を閉じる・Esc（ガード外）──▶ Closed(Denied "canceled")
   │                 └─TIMEOUT──▶ Closed(Denied "timeout")
   ├─窓を閉じる・Esc（ガード外）──▶ Closed(Denied "canceled")
   ├─TIMEOUT──▶ Closed(Denied "timeout")
   └─5 秒で ready が来ない・環境を作れない・ProcessFailed ──▶ FallingBack ──▶ TaskDialog に戻す（10）
```

- `Shown` で `choose(approve|timed)` を受けたら、本人確認に進む直前に、窓を出した時刻からの経過が `TIMEOUT` 未満かを確かめる（今の `confirm()` の `created` と同じ）。窓のメッセージの処理が遅れて、`WM_TIMER` より先に期限を過ぎた `choose` が処理されることがあるため。過ぎていれば `Denied("timeout")` にする
- `Loading` のあいだも、窓には閉じるボタンがある。ガードの外で窓を閉じた・Esc を押したら（`WM_CLOSE`）、拒否（`canceled`）で確定する。確定したあとに届いた `ready`、5 秒の時間切れ、`ProcessFailed` は捨て、TaskDialog に戻さない
- **TaskDialog に戻すことを予約したら、その時点で `FallingBack` の状態に移す。** `FallingBack` では、キューに残っていた `choose`・`ready`・`WM_CLOSE` をすべて捨てる。予約してから処理するまで `Shown` のままにすると、そのあいだに処理された `choose` で本人確認が始まり、そのあとに窓を壊すと Windows Hello の親が消え、使った本人確認の関数を TaskDialog に渡そうとすることにもなるため。戻す処理（10）は `FallingBack` の状態からだけ行う
- `Verifying` に入ったら、以降の `choose` はすべて捨てる。窓を閉じる操作（×・Alt+F4）も、今の `S_FALSE` と同じく受け付けない（K2）
- **窓は、`confirm()` の中で立てる WebView2 用の専用のスレッドで作る。** このスレッドは `CoInitializeEx(COINIT_APARTMENTTHREADED)` で STA に入り、窓の作成から WebView2 の後片付け・窓の破棄までをそこで行い、メッセージを回し続ける。呼び出し元のスレッドでは窓を作らない。user モードでは、接続のスレッドが `RoInitialize(RO_INIT_MULTITHREADED)` で MTA に入ってから `confirm()` を呼ぶ（`win/agent.rs`）ので、そのスレッドを STA に変えられないため。`confirm()` は、専用のスレッドが終わるのを待ってから戻る（呼び出し元から見た動きは今と同じ）
- 本人確認の関数は、今と同じく別のスレッドで走らせ、終わったら窓を閉じる知らせ（`PostMessageW`）を送る（K7）。Windows Hello の親は、専用のスレッドが作った窓の HWND
- `confirm()` の型（`confirm<T, F>(text, verify) -> Result<Outcome<T>, String>`）は変えない（K8）。呼び出し元の 3 か所は変えずに済む

## 7. 守りの保ち方

| # | WebView2 での保ち方 |
|---|---|
| K1 | 確認の窓は serk のトップレベルの窓なので、`Attention::attach` をそのまま使う。4-1 のとおり、WebView2 の準備を待たずに窓を出して前面に出す |
| K2 | Windows Hello の親は確認の窓（トップレベル）の HWND。WebView2 の子の窓（別のプロセス）は親にしない。本人確認のあいだは、画面に `verifying` を送ってボタンを押せなくし、Rust の側でも `choose` を捨てる。最前面の指定を外すのも今と同じ |
| K3 | 時間は Rust の窓のタイマー（`SetTimer`）で数え、窓を出した時点から数える。時間切れのあとに届いた `choose` では本人確認を始めない（`Shown` のときだけ受け、本人確認に進む直前に経過の時間も確かめる。6-3）。TaskDialog に戻したときも、残りの時間を引き継ぐ（10）。サービスの要求の期限（`expires_at`）を本人確認の関数の中で確かめるのも今のまま |
| K4 | 画面は、表示したときに［拒否］のボタンにフォーカスを置く（`autoFocus`）。Esc は、フォーカスに関係なく拒否（7-1。画面の側で `choose(deny)` を送る）。窓を閉じるのも拒否（`WM_CLOSE` で `Denied("canceled")`）。ブラウザのショートカットは切っているので、F5 などで画面が読み込み直されることも無い |
| K5 | Rust の側で `INPUT_GUARD` を持つ。始めるのは、窓を出したとき・画面の `ready` のとき・`WM_ACTIVATE`（`WA_ACTIVE`）のとき。`WA_CLICKACTIVE` では始め直さない。確認の窓の WebView2 は子の窓なので、トップレベルの窓の活性化は今と同じく serk の窓に届く。ガードのあいだに届いた `choose` と、今の世代（7-1）と違う `choose` は捨てる |
| K6 | **今のフック（`WH_GETMESSAGE`）は、WebView2 の中のキーには効かない。** キーの入力は、描画のプロセスの窓に届き、serk のスレッドのメッセージのキューを通らないため。WebView2 の `AcceleratorKeyPressed` も、Enter とスペースのように文字になるキーでは上がらない。そこで、押し続けたキーの扱いは画面の側（JS）で行う（下） |
| K7 | 6-3 のとおり |
| K8 | 6-3 のとおり |

### 7-1. 押し続けたキー（K6）を画面の側で扱う

ボタンの要素の既定の動き（Enter の押下・スペースの離しで `click`）を使わず、キーは自分で扱う。

- `keydown` で、`event.repeat` が `true` のものは捨てる
- **ガードのあいだに押し始めたキーは記録しない**（今の `filter_keys` と同じ。ガードの中で押し、ガードが明けてから離しても、押したことにしない）。ガードの状態は Rust だけが知っているので、Rust は、ガードを始めたときに `{"type":"guard","gen":N}`、明けたときに `{"type":"armed","gen":N}` を画面に送る。`gen` はガードの世代で、Rust がガードを始めるたびに 1 増やす。画面は `guard` を受けたら押した記録を消し、`armed` を受けるまで `keydown` を記録しない。最初の `show` はガードの中として扱う
- **`choose` には、押したキーを記録したときの `armed` の世代（`gen`）を付ける。Rust は、今の世代と同じで、かつ今がガードの外のときだけ受ける。** 画面がまだ新しい `guard` を処理していないうちに押したキー（前の世代の `armed` のまま記録したもの）が、新しいガードの明けたあとに届いても、世代が違うので捨てられる。マウスの `click` も、そのときの世代を付ける
- `keydown`（リピートでない、`armed` のあと）を受けたキーを「押した」と記録し、同じキーの `keyup` で、記録があるときだけ、フォーカスのあるボタンを押したことにする。この処理の対象は Enter とスペースだけにする
- **Esc は、フォーカスのあるボタンを押す処理から外す。** WebView2 にフォーカスがあると、Esc はホストの窓の `WM_CLOSE` にならない。フォーカスのあるボタンを押す処理に Esc を含めると、［承認］にフォーカスがあるときに、取り消すつもりの Esc で Windows Hello が始まる。そこで Esc は、上と同じ記録の規則（ガードの外で押し始め、`armed` の世代で記録し、同じキーを離した）を通ったときだけ、フォーカスに関係なく `choose(deny)` を送る
- 記録の無い `keyup`（ほかのアプリで押し始めたキーを離した）は捨てる
- `window` の `blur` と、Rust から `show` を受けたときに、押した記録を消す
- マウスは `click` で受ける。`event.isTrusted` が `false` のものは捨てる
- 押したら `choose` を送るだけで、窓を閉じるかは Rust が決める

画面の側で扱っても守る範囲は変わらない。K6 は利用者の打ち間違いを防ぐためのもので、同じユーザーで動くコード（偽の画面や、承認の鍵への直接の署名の依頼）からは守らない（ADR 0011 の 6）。承認を誤って押しても、Windows Hello の本人の操作が要る。Rust の側の K5 の時間のガードとあわせて、#88 の確かめ（ほかのアプリで Enter を押し続けたまま確認の窓が出ても、［拒否］にも承認にもならない）を、実機で流し直す（PR 3）。

## 8. 見た目（#67 のビジネス目標との対応）

| ビジネス目標 | どこで満たすか |
|---|---|
| 角丸、Mica、Segoe UI Variable、ライト・ダーク、高 DPI | 4 の窓の設定と、5-1 のフォント。ライト・ダークは WebView2 が `prefers-color-scheme` に OS の設定を渡す |
| 何の承認か・Vault・操作・呼び出し元・許可の範囲が読みやすい | 6-2 の行の配列を、画面の側で並べる。表にするかは #93 のあとで決める |
| 前面に出す仕組み・時間切れ・既定の［拒否］を変えない | 7 |

## 9. 呼び出し元ごとの扱い

- user モード（`serk-win-agent.exe` の `platform.rs`）と承認ヘルパー（`serk-approver.exe`）は、どちらも WebView2 の画面を使う
- `selftest`（`dev-tools`）も同じ `confirm()` を通るので、WebView2 の画面になる。TaskDialog に戻す経路を確かめるため、`selftest` に環境変数 `SERK_CONFIRM_UI=taskdialog` で TaskDialog を選べるようにする（`dev-tools` のときだけ読む。配布物では読まない）
- サービス（仮想アカウント）は画面を出さない（ADR 0011 の 3）。サービスのプロセスでは、ローダーを読み込む処理を通らない（3-3）

## 10. WebView2 の実行環境が無い・壊れているとき

**今の TaskDialog に戻す。** 止めない。

- WebView2 の実行環境（Evergreen）は Windows 11 に最初から入っていて、Windows 10 にも Microsoft Edge の更新で入っている。それでも、管理者が消した端末や、更新の途中で壊れた端末はあり得る
- 承認の守りは、署名の対象と範囲（ADR 0011 の 6）と、Rust の側の K1〜K5 にあり、画面の作りには無い。TaskDialog に戻しても守りは弱くならない。止めると、実行環境が無いだけで解錠も承認もできなくなる
- 戻すきっかけ：
  - ローダー（`WebView2Loader.dll`）が無い・読み込めない
  - `GetAvailableCoreWebView2BrowserVersionStringWithOptions` が実行環境を見つけられない
  - 環境・コントローラーの作成が失敗する
  - 4-1 の 5 秒のあいだに `ready` が来ない
  - 本人確認を始める前（`Loading` か `Shown`）に、ブラウザのプロセスかメインフレームの描画のプロセスの `ProcessFailed` が来る（表示したあとに落ちても、利用者が承認できずに時間切れを待つことにならないように）
- **WebView2 のイベントのコールバック（`ProcessFailed` など）の中では、戻すことを予約するだけにする。** コールバックの中で TaskDialog を開くと、コールバックが戻る前にモーダルのメッセージのループに入り、WebView2 が許さない再入になる。予約したら、その場で状態を `FallingBack` に移し（6-3。以降の `choose` を受けない）、窓に自分あてのメッセージ（`PostMessageW`）を送ってコールバックから戻り、そのメッセージを受けてから、コントローラーを閉じ、窓を壊し、専用のスレッドのメッセージのループを抜ける。TaskDialog はそのあとに開く（5 秒の時間切れも、タイマーのメッセージから同じ順で戻す）。このメッセージを受けたときに状態が `FallingBack` でなければ（拒否で確定していたなど）、何もしない
- 戻すときは、確認の窓を閉じてから TaskDialog の `confirm()` を呼ぶ。本人確認の関数はまだ使っていないので、そのまま渡せる。時間切れは数え直さず、最初の窓を出した時刻からの残りを TaskDialog に引き継ぐ（TaskDialog の `confirm()` に、締め切りの時刻を受ける内部の関数を足す。サービスの要求の期限は、今と同じく本人確認の関数の中でも確かめる）
- 承認のボタンを押したあと（`Verifying`）に描画のプロセスが落ちたら、戻さない。本人確認はそのまま続け（親は serk の窓なので影響しない）、終わったら閉じる
- 戻したことは、承認ヘルパーなら stderr に、user モードならイベントログ（`serk-agent` のソース）に 1 行書く。文面（Vault などの名前）は書かない
- 実行環境をインストーラーで入れること（Evergreen の bootstrapper の同梱など）はしない。配布物が大きくなり、TaskDialog に戻せば足りるため

## 11. 配布物・インストーラー・import の検査

### 11-1. 大きさの見込み

| 増えるもの | 見込み | 入る実行ファイル |
|---|---|---|
| `WebView2Loader.dll`（x64） | 約 160 KB（1 ファイル。`Program Files\serk\` に 1 つ置き、3 つの実行ファイルで分け合う） | — |
| `webview2-com` と `windows` 0.62 の重複 | 1 つの実行ファイルあたり 0.5〜1.5 MB（見込み。使うインターフェースの数で変わる） | `serk-win-agent.exe`、`serk-approver.exe` |
| 画面のビルドの出力（React・react-dom・部品・CSS） | 1 つの実行ファイルあたり 250〜400 KB（圧縮なし） | 同上 |

合わせて、MSI は 2〜4 MB ほど増える見込み。PR 1 と PR 2 で、実際の大きさを測って PR の本文に書く。見込みより大きく増えたら、3-3 の予備（使うインターフェースだけを生成する）に移るか、画面を `serk-approver.exe` だけに入れて user モードを TaskDialog のままにするかを、その時点で決める。

### 11-2. インストーラー（#44）

- `installer/wix/serk.wxs` に、`WebView2Loader.dll` の Component を足す（`Program Files\serk\`。ほかの 3 つの実行ファイルと同じフォルダ）。アップグレードとアンインストールは、ほかの Component と同じ扱いで置き換わり、消える
- **インストール後の検査の許可リスト（`crates/serk-win-agent/src/svcdata.rs` の `INSTALL_FILES`）に、`WebView2Loader.dll` とサードパーティの告知のファイルを足す。** 足さないと、`installer verify`（`check_install_entries`）が知らないファイルとして断り、MSI がロールバックする。ファイルの所有者と DACL の確かめは、今の 3 つの実行ファイルと同じものを当てる（`serk-win-setup` の、置くファイルの数を確かめるテストも合わせて直す）
- `release.yml` の `windows-exe` で、`webview2-com-sys` が同梱している `WebView2Loader.dll`（`OUT_DIR` に写される）を artifact に足す。crate の版と DLL の版がずれないよう、DLL は crate のものだけを使い、別のところから取ってこない
- **3-3 の予備（`webview2-com-sys` を使わず、`windows-bindgen` で型を作る）に移ったときは、`OUT_DIR` に DLL ができない。** そのときは、型の生成に使った WebView2 SDK と同じ版の NuGet のパッケージ（`Microsoft.Web.WebView2`）を、版を固定して取り、SHA-256 を照らしてから、中の `build/native/x64/WebView2Loader.dll` を artifact に足す。版とハッシュは、リポジトリの 1 つのファイルに書き、型の生成とこの取得の両方がそこから読む（版がずれないように）
- `WebView2Loader.dll` は Microsoft のバイナリで、WebView2 SDK のライセンスで再頒布できる。配布物に入れると決めた（13）。WebView2 SDK のライセンスの文を、配布物（MSI と `serk-setup.exe`）の第三者ライセンスの一覧に足す（一覧は #120 から、`third-party/generate.mjs` がビルドのたびに作る。WebView2 SDK の文は `third-party/static/webview2.txt`。`docs/release.md` の「第三者ライセンスの一覧」）
- MSI を使わずに user モードで動かす端末でも、`serk-win-agent.exe` と同じフォルダに `WebView2Loader.dll` が無ければ、10 のとおり TaskDialog に戻す（止めない）。user モードの配り方で DLL を一緒に置くかは、配り方を決めるときに合わせる
- WebView2 のユーザーデータのフォルダ（`%LOCALAPPDATA%\serk\webview2\`）は利用者ごとの場所なので、マシン単位の MSI のアンインストールでは消さない。InPrivate で作るので、中身は実行環境の設定などに限られる
- `serk-setup.exe`（MSI を埋め込んだもの）は画面を変えない。WebView2 には依存しない

### 11-3. import の検査（`scripts/check-win-imports.sh`）

- 今は `serk-setup.exe` だけを検査している（ダウンロードしたフォルダから昇格して動くので、KnownDLLs に無い DLL を import すると、同じフォルダに置かれた DLL を読む）。`serk-setup.exe` は WebView2 を使わないので、検査の結果は変わらない
- `serk-win-agent.exe`・`serk-approver.exe` には、ローダーを動的に読み込むので、`WebView2Loader.dll` の import が入らないことを確かめたい（3-3）。そこで、`release.yml` の `windows-exe` で、3 つの実行ファイルにも検査を流す。この 3 つは `Program Files` に置かれて、同じフォルダに DLL を置ける利用者はいない前提だが、検査を通すことで、サービスのプロセスにローダーが読み込まれないことも保てる。今のこの 3 つの import に、KnownDLLs に無い DLL（`bcrypt.dll` など）があれば、検査の対象を「`WebView2Loader.dll` が無いこと」だけに絞るオプション（`--deny <DLL>`）を足して流す。PR 1 で import の一覧を見て決める

## 12. ADR との関係（ADR そのものは、この設計の PR では直さない）

### #104 で ADR に入ったこと

#92 の決定を ADR に足す作業（#104）で、次はすでに入った。この設計はそれに合わせている。

- ADR 0002 の決定の 4：承認と解錠の画面を、サービスモードと user モードの両方で、WebView2 で WebUI と同じ部品（React・shadcn-m3e）の画面にする。画面のファイルは exe に埋め込み、外の物を読まない。承認の結果と Windows Hello の署名は Rust の側で扱う。前に出す仕組み（#61・#88）は今の Win32 の窓のまま使う。入力ガードと既定の［拒否］を保つ
- ADR 0011 の改訂の記録（「承認と解錠の画面の描画を WebView2 にする」）：TaskDialog を、WebView2 を載せる Win32 のホストの窓に置き換え、Windows Hello の親もその窓にする。サービスモードで画面を出すのは承認ヘルパーだけ、という決まりは変えない

### PR 5 で ADR に入れたこと（もとは「まだ入っていないこと」）

下の候補は、PR 5 で ADR 0002・0011 に入れた（それぞれの改訂の記録の「#67」）。ADR 0011 の 3 の本文は、書き直すと決めた。

#### ADR 0002

- **WebView2 Runtime が無い端末の扱い**：決定の 4 は「#67 で決める」としている。この設計は「今の確認のウィンドウ（TaskDialog）に戻す」に決めた（10）。インストーラーで実行環境を入れない、インストールの条件にもしない、ことも合わせて書く
- 決定の 1 の `serk-win-agent` の行に、WebView2 を `webview2-com` で使い、ローダーは動的に読み込むことを足す（3）
- Windows の配布物のビルドが、Rust だけでなく `bun` と `web/` のビルドにも依存するようになること（5-2）
- 却下した案に、承認の画面に `wry`（Tauri の WebView の層）を使わない理由（窓の層を持ち込むと、前に出す仕組みを作り直すことになる）を 1 行足す。「Tauri デスクトップ主体」の却下はそのまま

#### ADR 0011

- 決定の 1（配置）：`Program Files\serk\` に置くものに `WebView2Loader.dll` を足す。ローダーは実行ファイルと同じフォルダからだけ読み込み、サービスのプロセスでは読み込まないこと
- 決定の 3（承認）：本文の「ヘルパーは、#61 で作った確認のウィンドウ（`confirm.rs`）をそのまま使う」は、改訂の記録で「置き換えるまでの今の形を指す」と断ってある。置き換えたあとに、本文を「確認の窓の中身を WebView2 で描き、実行環境が無ければ TaskDialog に戻す」に書き直すかを決める
- 決定の 6（残る弱み）：承認ヘルパーと user モードのエージェントが、利用者のユーザーで動く WebView2 の実行環境のプロセス（`msedgewebview2.exe`）を起動すること、確認の文面がそのプロセスのメモリとクラッシュダンプに入ること（13 で受け入れると決めた）。どちらも同じユーザーのコードからは守らない範囲に入るので、守りの考え方は変わらないと書く
- 上の 3 点を、#67 の改訂として改訂の記録に足す

ADR 0004 の決定 2（承認画面のコンテキスト表示）は、出す中身を変えないので改めない。

## 13. 決定（2026-12-09、lead が決めた）

- **`WebView2Loader.dll` は配布物に入れる。** WebView2 SDK のライセンスで再頒布できる。入れない道は、MSVC でビルドして静的にリンクする（同じ Microsoft のコードが実行ファイルに入るので、ライセンスの告知は同じく要り、クロスビルドの作りも変わる）か、文書化されていない内部の関数を呼ぶ（3-3 で採らないとした）かで、どちらも今より悪い。WebView2 SDK のライセンスの文を、配布物の第三者ライセンスの一覧に足す（PR 4 の作業）
- **確認の文面（Vault・アイテム・申告の名前）が、WebView2 の描画のプロセスのメモリと、落ちたときのクラッシュダンプに入ることは受け入れる**（6-1）。どちらのプロセスも利用者のユーザーで動くので、同じユーザーで動くコードからは守らないという ADR 0011 の 6 の守る範囲は変わらない。今の TaskDialog でも、文面は serk のプロセスのメモリとそのダンプに入る。WebView2 のクラッシュダンプを出さない設定（環境のオプションやブラウザの引数）が取れるかを PR 1 で確かめ、取れれば入れる
- **クラッシュダンプは消す**（PR 1 の確かめのあと、lead が決めた）。PR 1 で確かめたところ、Microsoft へ送ることは環境のオプション `IsCustomCrashReportingEnabled = true` で止められる（PR 1 で入れた）が、ディスクに書くことを止める API は無い。そこで PR 3 で、確認の窓を閉じたあとに、`ICoreWebView2Environment11::FailureReportFolderPath` が返すフォルダの中身を消す。文書化されていないブラウザの引数（`--disable-breakpad` など）は、効くかの保証が無いので使わない

## 14. 実装の段取り（PR の分け方）

| PR | 中身 | 確かめること |
|---|---|---|
| 1 | `webview2` モジュールの土台：ローダーの動的な読み込み、環境とコントローラーの作成、5-3 の設定、`WebResourceRequested` で固定の HTML（仮の 1 枚）を返す。feature `webview-ui` を足す（既定は off）。`confirm()` はまだ TaskDialog のまま。`selftest` に、仮の画面を出すだけのサブコマンドを足す（`dev-tools`） | import に `WebView2Loader.dll` が無いこと（3-3。入るなら予備に切り替える）、WebView2 のクラッシュダンプを出さない設定が取れるか（13）、実行ファイルの大きさ、仮の画面から外の URL・DevTools・右クリック・F5 が効かないこと（実機） |
| 2 | 承認の画面のビルド（`web/approval.html`、`build:approval`、ESLint の import の制限）と、`build.rs` での埋め込み。画面は 6-2 のメッセージだけを扱う最小の見た目。7-1 のキーの扱いと、その単体テスト（Vitest） | 画面のテスト、CSP の違反が無いこと（実機のコンソール）、埋め込んだ後の大きさ |
| 3 | `confirm()` を WebView2 の確認の窓にする：4 の窓、6-3 の状態、7 の守り、10 の TaskDialog に戻す経路。`SERK_CONFIRM_UI=taskdialog`（`dev-tools`） | 実機：user モードの解錠と高機密の承認、承認ヘルパーの `--self-check`、#88 の確かめ（Enter を押し続けたまま出す）、前面に出られないときの点滅と通知、時間切れ、実行環境を見つけられないときに TaskDialog に戻ること |
| 4 | 配布：`release.yml`（`bun` のビルド、feature 付きのビルド、`WebView2Loader.dll` を artifact に足す、3 つの実行ファイルの import の検査）、`serk.wxs` の Component、WebView2 SDK のライセンスの文を配布物の第三者ライセンスの一覧に足す（13）、`INSTALL_FILES` の許可リスト（11-2） | MSI のインストール・アップグレード・アンインストールで DLL が置かれ、消えること（実機） |
| 5 | ADR 0002・0011 の改訂（12 の「まだ入っていないこと」）と、`crates/serk-win-agent/README.md` の確認のウィンドウの説明 | — |
| 6 | 見た目の仕上げ：#92 の 2 で選んだブランドの見た目と、#93 の部品で画面を作り直す。本文を表にするか（6-2） | #67 のビジネス目標の 3 点を、実機で並べて確かめる |

PR 1〜3 は順に積む。PR 4 は PR 3 のあと、PR 5 は PR 3 のあとならいつでもよい。PR 6 は #93 のあと。

## 15. 参照

- `crates/serk-win-agent/src/win/confirm.rs`、`attention.rs`、`approver.rs`、`hello.rs`、`platform.rs`、`selftest.rs`
- `scripts/check-win-imports.sh`、`.github/workflows/release.yml`、`installer/wix/serk.wxs`
- WebView2 の API リファレンス（`ICoreWebView2Settings`、`ICoreWebView2ControllerOptions`、`WebResourceRequested`、`CreateCoreWebView2EnvironmentWithOptions`）：https://learn.microsoft.com/microsoft-edge/webview2/reference/win32/
- `webview2-com`：https://github.com/wravery/webview2-rs
