/// <reference types="vitest/config" />
import { fileURLToPath } from "node:url";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// serk-server の既定の待ち受けアドレス（`SERK_BIND` で変えた場合は SERK_API_ORIGIN で合わせる）
const apiOrigin = process.env.SERK_API_ORIGIN ?? "http://127.0.0.1:8080";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    // shadcn と shadcn-m3e の部品のソースは `@/` で src を指す
    alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) },
  },
  server: {
    proxy: {
      "/api": apiOrigin,
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    // 書体のファイルは小さくても CSS に埋め込まない。埋め込むと、その字を使わない画面でも毎回 CSS と一緒に読み込む
    assetsInlineLimit: (file) => (/\.woff2?$/.test(file) ? false : undefined),
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/test-setup.ts"],
  },
});
