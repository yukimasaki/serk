/// <reference types="vitest/config" />
// 承認と解錠の画面（approval.html）のビルド（#67。設計は docs/design/67-webview2-approval.md の 5）。
//
// 出力は web/dist-approval/。serk-win-agent の build.rs が、.vite/manifest.json と approval.html を読んで
// 実行ファイルに埋め込む。CSP（default-src 'none'; script-src 'self'; style-src 'self'）で読めるよう、
// インラインのスクリプト・スタイル・data: の埋め込みを出さない。
import { fileURLToPath } from "node:url";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  // 部品と見た目は WebUI（#93）の M3E の部品と Tailwind CSS を使う（src/components/m3e）
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) },
  },
  base: "/",
  build: {
    outDir: "dist-approval",
    emptyOutDir: true,
    manifest: true,
    // 画像などを data: で JS・CSS に入れない（すべてファイルにする）
    assetsInlineLimit: 0,
    // modulepreload の polyfill は、HTML にインラインのスクリプトを出すことがあるので使わない
    modulePreload: { polyfill: false },
    rollupOptions: {
      input: "approval.html",
    },
  },
  test: {
    environment: "jsdom",
    globals: true,
    include: ["src/approval/**/*.test.{ts,tsx}"],
    setupFiles: ["./src/approval/test-setup.ts"],
  },
});
