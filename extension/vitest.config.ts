import { resolve } from "node:path";
import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    alias: { "@web": resolve(__dirname, "../web/src") },
    // 共有のテストのコード（web/src/test）が読む vitest も、拡張の node_modules から読む
    // （web/ の依存を入れていなくても動き、vi が 2 つにならないように）。
    // 共通の部品（web/src/brand）が読む React も同じ（2 つになると、部品の hooks が動かない）。
    dedupe: ["vitest", "react", "react-dom"],
  },
  test: {
    environment: "node",
    globals: true,
    include: ["src/**/*.test.{ts,tsx}"],
    setupFiles: ["./src/test/setup.ts"],
  },
});
