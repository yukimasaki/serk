# serk

セルフホスト可能・ゼロ知識・高速 CLI・Windows Hello × WSL2 IPC 連携・軽量 WebUI を備えたシークレットマネージャー（OSS）。

名前の由来：**SE**cret **R**ust **K**ey / **SE**c**R**et **K**eeper（古ノルド語 `serkr`＝鎧・鎖帷子にかけ、シークレットをゼロ知識の鎧で守る）。

## 設計方針（決定済み）

- **管理対象**：初期は開発・運用用シークレットに特化し、データモデルは将来のログイン・TOTP 等へ広げられる汎用構造とする（コアの Bounded Context は共通）
- **バックエンド / CLI / エージェント**：Rust で統一（`core` / `server` / `cli` / `win-agent` / `wasm`）
- **WebUI**：React + Vite の純 SPA を Rust サーバから静的配信（`rust-embed`）
- **暗号化**：クライアント側復号（ゼロ知識 / E2EE）。マスターパスワード + 128bit Secret Key の二要素鍵導出
- **Windows Hello × WSL2 連携**：Windows 常駐エージェント + WSL2 interop ブリッジ経由の IPC、Vault 単位の段階承認
- **CLI 体験**：1Password CLI（`op`）型の汎用読み書き（`item` / `read` / `run` / `inject`）＋ テンプレート展開・検証エンジン（テンプレート定義は各利用側リポジトリに同梱）
- **ストレージ**：SQLite 既定（単一バイナリ＋単一ファイル運用）、将来 PostgreSQL へ拡張可能
- **ライセンス**：`MIT OR Apache-2.0`

## ドキュメント

- [ADR 一覧](docs/adr/README.md)
- [同思想 OSS および Windows Hello / WSL IPC 調査（2026-12）](docs/research/oss-landscape-2026-12.md)
