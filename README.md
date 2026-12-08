# serk

Self-hostable, zero-knowledge secret manager with a fast Rust CLI, Windows Hello + WSL2 IPC integration, and a lightweight WebUI.

> **Status**: Early design phase (ADRs in progress). Not ready for production secrets yet.

## 名前の由来

**SE**cret **R**ust **K**ey / **SE**c**R**et **K**eeper。古ノルド語の `serkr`（鎧・鎖帷子）にかけ、シークレットをゼロ知識の鎧で守る意味を込めています。

## 試してみる

手元でサーバと WebUI を立ち上げて、ブラウザと CLI で同じ Vault を読み書きするまでの手順です。Linux と WSL2（Ubuntu などのディストロの中）で実行します。試用向けなので、本物のシークレットは入れないでください。

### 1. 前提を入れる

- C コンパイラ（Debian / Ubuntu なら `sudo apt install build-essential`）
- Rust（[rustup](https://rustup.rs/)。使うバージョンと `wasm32-unknown-unknown` は `rust-toolchain.toml` で指定しています）
- [Bun](https://bun.sh/)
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

1. <http://127.0.0.1:8080> を開き、「新規登録」を押す
2. メールアドレス（例：`dev@example.com`）と 12 文字以上のマスターパスワードを入力して「次へ」を押す
3. 表示された **Secret Key を控える**（あとから表示できません。CLI のログインにも使います）。「Secret Key を保管しました」にチェックして「登録」を押す
4. メールアドレス、マスターパスワード、Secret Key でログインする
5. 「新規 Vault」で、名前を `dev` にして作成する
6. 「新規アイテム」で、タイトルを `api`、フィールド名を `token` にし、値に適当な文字列を入れて「保存」を押す

### 4. CLI で読む

別の端末を開き、まず起動用スクリプトが表示した 2 つの `export` の行を実行します。次のような行です。

```sh
export SERK_HOME='<データのディレクトリ>/serk-dev/cli'
export PATH='<CLI をビルドしたディレクトリ>':"$PATH"
```

`SERK_HOME` は、試用の CLI の状態を普段使いの状態（`~/.config/serk`）と分けるための指定です。以下のコマンドは、この 2 行を実行した端末で流してください。マスターパスワードと Secret Key は端末で聞かれます。

```sh
serk login --server http://127.0.0.1:8080 --email dev@example.com --no-agent
serk read serk://dev/api/token

# 値をファイルに書かず、子プロセスの環境変数に渡す
API_TOKEN=serk://dev/api/token serk run -- sh -c 'echo "API_TOKEN は ${#API_TOKEN} 文字です"'

# CLI で作ったアイテムは、WebUI の「同期」で表示される
serk item create db --vault dev --generate password
```

- `--no-agent` は、Windows の常駐エージェントを使わず、Linux カーネルの鍵束で解錠する指定です。WSL2 では必ず付けてください
- 解錠は 15 分で切れます。切れたら `serk unlock` を実行してください

最初からやり直すときは、次の順に消します。

1. `export` の 2 行を実行した端末で `serk purge` を実行する。確認に表示されるディレクトリが `serk-dev/cli` であることを確かめてから `y` を入力する（`SERK_HOME` を指定していない端末で実行すると、普段使いの CLI の状態が消えます）
2. サーバを止める
3. 起動用スクリプトが `DB :` に表示したファイルを、同じ名前の `-wal`・`-shm` のファイルと一緒に削除する

## 目指す特徴

- **セルフホスト可能・単一バイナリ運用**：Rust サーバ（`axum`）＋ SQLite（WAL モード）を既定とし、軽量に運用可能（将来 PostgreSQL へ拡張可能）
- **ゼロ知識暗号化（E2EE）**：クライアント側でのみ復号。マスターパスワード + 128bit Secret Key の二要素鍵導出。Rust 暗号コアを CLI・Windows エージェント・WebUI（WASM）で共有
- **軽量な WebUI**：React + Vite の純 SPA を Rust サーバから静的配信（`rust-embed`）。クライアント側メモリ検索と仮想スクロールで軽快に動作
- **Windows Hello × WSL2 IPC 連携**：Windows 常駐エージェントが Windows Hello による解錠・段階承認（通常 Vault は時間キャッシュ、本番 Vault は都度承認）を管理し、WSL2 側 CLI からは軽量 interop ブリッジ経由で安全に利用
- **強力な CLI とテンプレート配布エンジン**：
  - 1Password CLI（`op`）型の汎用読み書き（`item` / `read` / `run` / `inject`、ランダム生成＋即保存）
  - 宣言的なテンプレートを解釈して `.env` 生成・必須チェック・`--dry-run`・外部コマンドへの標準入力渡しを行う汎用エンジン（テンプレート定義自体は利用側リポジトリに同梱）
- **汎用データモデル**：初期スコープは開発・運用用シークレットに絞りつつ、データモデルは将来のログイン・TOTP 等へ広げられる汎用構造

## ワークスペース構成

- `crates/serk-core`：暗号処理、鍵導出、データモデル、シリアライズ（ネイティブ / WASM 共通）
- `crates/serk-wasm`：`serk-core` の `wasm-bindgen` ラッパー
- `crates/serk-server`：HTTP API サーバ・同期ストレージ・WebUI 静的配信
- `crates/serk-cli`：CLI 本体（汎用読み書き＋テンプレート配布エンジン）
- `crates/serk-win-agent`：Windows 常駐エージェント（Windows Hello + Named Pipe IPC）および WSL2 interop ブリッジ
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

`serk-server` は `web/dist` を release ビルドに埋め込みます。待ち受けアドレスと DB は環境変数 `SERK_BIND`（既定 `127.0.0.1:8080`）と `SERK_DATABASE_URL`（既定はカレントディレクトリの `sqlite://serk.db?mode=rwc`）で変えられます。差分同期の削除記録は 90 日で消えます（`SERK_TOMBSTONE_RETENTION_DAYS` で日数を変えられます。`0` なら消しません。それより長く同期していなかった端末は、次の同期で全件を取り直します）。WebUI の開発サーバ（`bun run dev`）は `/api` を `serk-server` へプロキシします。

## ドキュメント

- [ADR 一覧（Architecture Decision Records）](docs/adr/README.md)
- [同思想 OSS および Windows Hello / WSL IPC 調査（2026-12）](docs/research/oss-landscape-2026-12.md)
- [エージェント・開発者向け規約](AGENTS.md)

## ライセンス

Apache License 2.0（`Apache-2.0`）
