# 0002. 全体技術スタック（Rust 統一・React + Vite 純 SPA・SQLite 既定）

- 状態: 決定
- 日付: 2026-12-08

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
- `serk-win-agent`：Windows 常駐エージェント（Microsoft 公式 `windows` crate による WinRT Windows Hello 連携＋Named Pipe IPC）および WSL2 用軽量ブリッジ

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

## 却下した案

- **Go 統一**：ビルド速度とクロスコンパイルは優秀だが、WinRT（Windows Hello）の呼び出しが煩雑になり、ブラウザ側復号の WASM 共有も重いため却下
- **TypeScript（Bun）サーバ + Rust CLI**：言語が 2 つに分かれ、単一バイナリ配布と型・暗号コアの共有が崩れるため却下
- **Svelte 5 / SolidJS**：ランタイムは最軽量だが、エージェント 100% 実装時の構文混在・エコシステム面で React + Vite に劣るため却下
- **HTMX 等のサーバ描画**：クライアント側復号（ゼロ知識）と構造的に両立しないため却下
- **Tauri デスクトップ主体**：ブラウザだけで他端末から開くセルフホストの手軽さが落ちるため、Web アプリケーションを主軸とした
- **PostgreSQL 必須**：個人セルフホストのたびに DB サーバと `pg_dump` 運用が必要になり導入障壁が上がるため却下
