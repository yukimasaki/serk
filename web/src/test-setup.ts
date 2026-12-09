import "@testing-library/jest-dom/vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { setCostChecksForTests } from "./vault/kdfPolicy";
import { initSync } from "./wasm/pkg/serk_wasm.js";

// jsdom では `fetch` で WASM を読めないので、ビルドした `.wasm` をファイルから読み込んでおく。
// `loadWasm()` の `init()` は、読み込み済みならそのまま返る。
initSync({ module: readFileSync(resolve(__dirname, "wasm/pkg/serk_wasm_bg.wasm")) });

// テストは軽いコスト（64 KiB・1 回）で鍵を導出するので、`serk-core` の範囲の代わりに広い範囲で検査する。
// `serk-core` の範囲での検査は、`kdfPolicy` を `null` に戻すテストで確かめる。
const inTestRange = (c: { memory_kib: number; iterations: number; parallelism: number }) =>
  c.memory_kib >= 8 && c.memory_kib <= 4 * 1024 * 1024 && c.iterations >= 1 && c.iterations <= 10 && c.parallelism >= 1 && c.parallelism <= 4;
setCostChecksForTests({ base: inTestRange, master: inTestRange });

// jsdom には Web Animations API（`Element.animate`）が無い。M3E の部品の波紋（ripple）が押したときに
// 呼ぶので、何もしないアニメーションを返す。
if (typeof Element !== "undefined" && typeof Element.prototype.animate !== "function") {
  Element.prototype.animate = function animate() {
    return {
      cancel() {},
      finish() {},
      currentTime: 0,
      finished: Promise.resolve(),
      addEventListener() {},
      removeEventListener() {},
    } as unknown as Animation;
  };
}
