# serk の Chrome 拡張

serk のログイン情報をブラウザで使うための拡張です。設計は [ADR 0014](../docs/adr/0014-browser-extension-scope-and-threat-model.md) にあります。今の段（#110）では、ログイン、拡張で使う Vault の選択、ロックの解除、選んだ Vault の同期、ロックまでができます。サイトへの入力は #111 で足します。

## 作り

- `src/core/`：service worker の処理（WXT に依らない）。`controller.ts` がログイン・選択・解錠・同期・ロックを持つ
- `src/ui/`：ポップアップの画面（React と Tailwind。見た目は #93 で決める）
- `src/entrypoints/`：WXT の入口（service worker とポップアップ）
- WebUI と同じコード（API のクライアント、鍵導出の検査、確認済みの基準、`serk-wasm`）は、写さずに `@web`（`../web/src`）から読む

鍵は service worker の WASM の中（`serk-wasm` の鍵束）にだけ持ち、ポップアップには渡しません。

## ビルドとテスト

Rust（`wasm32-unknown-unknown` のターゲット）、`wasm-bindgen-cli`（`Cargo.lock` と同じ版）、Bun が要ります。

```bash
bun install
bun run build       # serk-wasm をビルドしてから .output/chrome-mv3 に出す
bun run typecheck
bun run lint
bun run test        # Vitest
```

e2e は、ビルドした拡張を Chromium に読み込ませ、手元の `serk-server`（空の SQLite）に対して、ログインからロックまでを通します。

```bash
cargo build -p serk-server     # リポジトリのルートで
bun run build
bunx playwright install chromium
bun run e2e
```

## 手で入れて試す

1. `bun run build` で `.output/chrome-mv3` を作る
2. Chrome で `chrome://extensions` を開き、「デベロッパー モード」を有効にする
3. 「パッケージ化されていない拡張機能を読み込む」で `.output/chrome-mv3` を選ぶ
4. ツールバーの拡張のアイコンからポップアップを開き、サーバの URL・メールアドレス・マスターパスワード・Secret Key を入れてログインする（サーバへのアクセスを求める画面が出たら許可する）
