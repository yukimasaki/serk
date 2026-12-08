# serk

Self-hostable, zero-knowledge secret manager with a fast Rust CLI, Windows Hello + WSL2 IPC integration, and a lightweight WebUI.

> **Status**: Early design phase (ADRs in progress). Not ready for production secrets yet.

## 名前の由来

**SE**cret **R**ust **K**ey / **SE**c**R**et **K**eeper。古ノルド語の `serkr`（鎧・鎖帷子）にかけ、シークレットをゼロ知識の鎧で守る意味を込めています。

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

必要なもの：Rust（stable、`rust-toolchain.toml` で `wasm32-unknown-unknown` も入る）、Bun、`wasm-bindgen-cli`（`Cargo.lock` の `wasm-bindgen` と同じバージョン。例：`cargo install wasm-bindgen-cli --version <バージョン>`）。

WebUI の `bun run typecheck` / `test` / `build` / `dev` は、先に `serk-wasm` をビルドして `web/src/wasm/pkg` に JS のバインディングを出す（`bun run wasm`）。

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

# WebUI を埋め込んだサーバ（web/dist をビルドしてから）
cargo run --release -p serk-server   # http://127.0.0.1:8080
```

`serk-server` の待ち受けアドレスと DB は環境変数 `SERK_BIND`（既定 `127.0.0.1:8080`）と `SERK_DATABASE_URL`（既定 `sqlite://serk.db?mode=rwc`）で変えられます。WebUI の開発サーバ（`bun run dev`）は `/api` を `serk-server` へプロキシします。

## ドキュメント

- [ADR 一覧（Architecture Decision Records）](docs/adr/README.md)
- [同思想 OSS および Windows Hello / WSL IPC 調査（2026-12）](docs/research/oss-landscape-2026-12.md)
- [エージェント・開発者向け規約](AGENTS.md)

## ライセンス

Apache License 2.0（`Apache-2.0`）
