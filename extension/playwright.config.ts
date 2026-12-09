import { defineConfig } from "@playwright/test";

// 拡張を Chromium に読み込ませ、手元の serk-server に対してログインから同期・ロックまでを通す。
// 先に `bun run build` で拡張を、`cargo build -p serk-server` でサーバをビルドしておく
// （e2e/harness.ts の SERK_SERVER_BIN で別のサーバのバイナリを指せる）。
export default defineConfig({
  testDir: "e2e",
  workers: 1,
  timeout: 5 * 60 * 1000,
  expect: { timeout: 20 * 1000 },
  reporter: [["list"]],
});
