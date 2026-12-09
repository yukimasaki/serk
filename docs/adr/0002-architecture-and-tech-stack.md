# 0002. 全体技術スタック（Rust 統一・React + Vite 純 SPA・SQLite 既定）

- 状態: 決定
- 日付: 2026-12-08（2026-12-09 に 2 回改訂。下の「改訂の記録」）

## 背景

実装は AI エージェント 100% で進める前提で、以下の要件をすべて満たす技術スタックを選ぶ必要がある。

1. CLI が数十ミリ秒で起動し、単一バイナリで配布できること
2. Windows Hello（WinRT API）と Named Pipe を扱う Windows 常駐エージェントを軽量に実装できること
3. クライアント側復号（ゼロ知識）の暗号実装を CLI・Windows エージェント・WebUI で二重管理しないこと
4. 1Password のような重い WebUI を避けつつ、エージェント 100% で高い保守性と機能追加速度を維持できること
5. 個人〜小規模チームのセルフホストが単一バイナリ＋簡単なバックアップで運用できること

## 決定

### 1. バックエンド・CLI・エージェント・暗号コア：Rust 統一

Cargo workspace で以下のクレート構成を基本とする。

- `serk-core`：暗号処理、鍵導出、データモデル、シリアライズ（ネイティブと WASM の両対応）
- `serk-wasm`：`serk-core` の `wasm-bindgen` ラッパー（WebUI のブラウザ側復号・暗号化に使用）
- `serk-server`：HTTP API サーバ（`axum` + `sqlx`）および WebUI 静的ファイルの埋め込み配信（`rust-embed`）
- `serk-cli`：CLI 本体（`clap` ベース、汎用読み書き＋テンプレート展開エンジン）
- `serk-win-agent`：Windows 常駐エージェント（Microsoft 公式 `windows` crate による WinRT Windows Hello 連携＋Named Pipe IPC）および WSL2 用軽量ブリッジ。承認と解錠の画面は WebView2 を `webview2-com` で使って出す（4）。WebView2 のローダー（`WebView2Loader.dll`）は import せず、画面を出すときだけ、実行ファイルと同じフォルダから絶対パスで読み込む（サービスのプロセスには読み込ませない）

採用理由：
- `zeroize` / `secrecy` により、鍵と平文をメモリから確実に消去できる
- `serk-core` を WASM 化することで、CLI・Win エージェント・WebUI の暗号処理を 1 実装に統一できる（先行事例：Sotto）
- 厳格な型システム・所有権検査・`clippy` が、エージェント 100% 実装時のバグをコンパイル時に弾くガードレールになる
- 単一バイナリ・省メモリでセルフホスト運用が軽い

### 2. フロントエンド（WebUI）：React + Vite の純 SPA

- **React + TypeScript + Vite の純 SPA** とし、SSR フレームワーク（Next.js 等）は使わない
- ビルド成果物を `serk-server` に `rust-embed` で埋め込み、サーバ単一バイナリから静的配信する
- 軽快さは「純 SPA ＋ 仮想スクロール（TanStack Virtual 等）＋ WASM ローカル復号・メモリ上検索」で担保する

採用理由：
- エージェント 100% 実装において、TypeScript + JSX は構文が単一かつ学習データが最大であり、`tsc` + ESLint + Vitest + Playwright のガードレールを厚く敷ける
- Svelte 5（Runes と旧構文の混在リスク）より手戻りが少なく、コマンドパレット・アクセシブルな UI 部品のエコシステムも豊富

### 3. サーバストレージ：SQLite 既定、PostgreSQL 拡張可能

- 既定のストレージは **SQLite（WAL モード）** とする。単一バイナリ＋単一 DB ファイルで起動でき、age 等で暗号化したオブジェクトストレージ（Cloudflare R2 等）への毎日バックアップとも相性が良い
- DB アクセス層は `sqlx` およびリポジトリトレイトで抽象化し、将来チーム・Managed Cloud 用途で **PostgreSQL へ拡張できる構造** にする

### 4. UI の部品と、同じ部品を使う画面（#92）

WebUI・Chrome 拡張・Windows の承認と解錠の画面を、同じ部品と同じ見た目でそろえる。

- **WebUI の部品**：shadcn/ui と Tailwind CSS に、[shadcn-m3e](https://github.com/Crysta1221/shadcn-m3e) のレジストリ（`@m3e`）の部品を足し、Material 3 Expressive の見た目にする（#93）
- **フォームの入力の確かめ**：react-hook-form と zod を使う（#94）
- **Chrome 拡張**：WXT で作る。拡張の画面と処理は WXT に依らない場所に置き、保存とやりとりはブラウザの API（`chrome.storage`・`chrome.runtime` など）を直接使う。あとで Vite だけの作りへ移れるようにするため（#96）
- **Windows の承認と解錠の画面**：WebView2 で、WebUI と同じ部品（React・shadcn-m3e）の画面を出す。サービスモード（承認ヘルパー）と user モード（常駐エージェント自身）の両方で、同じ画面を使う（利用者が求めるのは、動き方によらず WebUI と同じ見た目であること）。画面のファイルは exe に埋め込み、外の物（ネットワークの URL、ディスクのファイル）を読まない。承認の結果と Windows Hello の署名は Rust の側で扱う。前に出す仕組み（#61・#88）は今の Win32 のウィンドウのまま使う（#67）。WebView2 Runtime が無い・壊れている端末や、本人確認を始める前に WebView2 が使えなくなったとき（MSI を使わない user モードの端末でローダーを置いていないときも含めて）は、今の確認のウィンドウ（TaskDialog）に戻す（#67）。インストーラーで実行環境を入れることも、インストールの条件にすることもしない。承認の守りは署名の対象と範囲（ADR 0011 の 6）にあり、画面の作りには無いので、戻しても守りは弱くならない。打ち間違いを防ぐ入力ガードは、TaskDialog でも同じ規則で保つ（ADR 0011 の 3）。Windows 11 には実行環境が最初から入っている。配る実行ファイルはこの画面を既定で使う（cargo の feature `webview-ui` を配布のビルドで on にする）。今の確認のウィンドウの入力ガードと、既定のボタンを［拒否］にする守りは、新しい画面でも保つ。ADR 0011 の 3 の承認ヘルパーの決まりとの関係は、ADR 0011 の改訂の記録に書く

純 SPA の軽さ（2）との関係：

- shadcn/ui と shadcn-m3e は、パッケージとしてまるごと入れるのではなく、使う部品のソースだけをリポジトリに写す。使わない部品は写さない
- Tailwind CSS は、ソースで使ったクラスだけを CSS に出す
- 部品やライブラリを足す PR では、`vite build` が出す JS と CSS の大きさを足す前と比べ、増えた分を PR の本文に書く

Windows の承認と解錠の画面のビルド（#67）：

- 画面は `web/` の別の入口（`web/approval.html`・`web/src/approval/`）で、`bun run build:approval` が `web/dist-approval/` に出す。承認の画面からは、暗号・サーバの API・Vault のモジュールを読まない（ESLint で止める）
- `serk-win-agent` の `build.rs` が、feature `webview-ui` のときに `web/dist-approval/` を実行ファイルに埋め込む。そのため、Windows の配布物のビルドは、Rust だけでなく `bun` と `web/` のビルドにも依存する

## 却下した案

- **Go 統一**：ビルド速度とクロスコンパイルは優秀だが、WinRT（Windows Hello）の呼び出しが煩雑になり、ブラウザ側復号の WASM 共有も重いため却下
- **TypeScript（Bun）サーバ + Rust CLI**：言語が 2 つに分かれ、単一バイナリ配布と型・暗号コアの共有が崩れるため却下
- **Svelte 5 / SolidJS**：ランタイムは最軽量だが、エージェント 100% 実装時の構文混在・エコシステム面で React + Vite に劣るため却下
- **HTMX 等のサーバ描画**：クライアント側復号（ゼロ知識）と構造的に両立しないため却下
- **Tauri デスクトップ主体**：ブラウザだけで他端末から開くセルフホストの手軽さが落ちるため、Web アプリケーションを主軸とした
- **承認と解錠の画面に `wry`（Tauri の WebView の層）を使う**：窓の層まで持ち込むので、前に出す仕組み（#61・#88）と Windows Hello の親の窓を `wry` の作りに合わせて作り直すことになるため却下（#67）。窓は serk が Win32 で作り、WebView2 の COM の型とハンドラーだけを持つ `webview2-com` を使う。`webview2` crate は 2021 年から更新が無いので使わない
- **PostgreSQL 必須**：個人セルフホストのたびに DB サーバと `pg_dump` 運用が必要になり導入障壁が上がるため却下

## 改訂の記録

### 2026-12-09：UI の部品と、同じ部品を使う画面を決める（#92）

#92 のコメント（UI の技術スタックの決定）の 1・3・4・6 を、「決定」の 4 に足した。

- 承認と解錠の画面は、サービスモードと user モードの両方で WebView2 の同じ画面にする。今の確認のウィンドウの入力ガードと、既定の［拒否］は保つ（ADR 0011 の改訂の記録）
- 2 の「純 SPA」と「SSR フレームワークを使わない」は変えない。部品は使うものだけをソースで写し、ビルドの大きさを PR ごとに見ることで、軽さを保つ
- Chrome 拡張の復号の場所（#92 のコメントの 5）は、#96 の ADR に書く。この ADR では、拡張の作り（WXT）だけを決める
- ブランドの見た目（#92 のコメントの 2）は、試作を並べて選ぶ進め方の決定なので、ADR には書かない

### 2026-12-09：承認と解錠の画面を実装に合わせる（#67）

#67 の実装（設計は `docs/design/67-webview2-approval.md`）で決めたことを、「決定」の 1 と 4 と「却下した案」に足した。

- 4 の「WebView2 Runtime が無い端末での扱いは #67 で決める」を、「TaskDialog に戻す。インストーラーで入れず、インストールの条件にもしない」に改めた。配る実行ファイルは feature `webview-ui` で WebView2 の画面を既定で使う
- 1 の `serk-win-agent` に、WebView2 を `webview2-com` で使い、ローダーを動的に読み込むことを足した。`webview2-com-sys` は、GNU の target では `WebView2Loader.dll` を import する作りだが、関数を呼ばなければ import は作られないことを、クロスビルドした exe で確かめた（関数は `GetProcAddress` で取る）
- 4 に、承認の画面のビルドと埋め込みを足した。Windows の配布物のビルドが `bun` と `web/` に依存することを書いた
- 却下した案に、承認の画面に `wry` を使わない理由を足した。「Tauri デスクトップ主体」の却下はそのまま
