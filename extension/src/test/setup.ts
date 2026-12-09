import "@testing-library/jest-dom/vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { setCostChecksForTests } from "@web/vault/kdfPolicy";
import { initSync } from "@web/wasm/pkg/serk_wasm.js";

// テストでは、ビルドした `.wasm` をファイルから読み込んでおく（service worker の `loadWasm` の代わり）。
initSync({ module: readFileSync(resolve(__dirname, "../../../web/src/wasm/pkg/serk_wasm_bg.wasm")) });

// テストは軽いコスト（64 KiB・1 回）で鍵を導出する（WebUI のテストと同じ）。
const inTestRange = (c: { memory_kib: number; iterations: number; parallelism: number }) =>
  c.memory_kib >= 8 && c.memory_kib <= 4 * 1024 * 1024 && c.iterations >= 1 && c.iterations <= 10 && c.parallelism >= 1 && c.parallelism <= 4;
setCostChecksForTests({ base: inTestRange, master: inTestRange });
