import "@testing-library/jest-dom/vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { initSync } from "./wasm/pkg/serk_wasm.js";

// jsdom では `fetch` で WASM を読めないので、ビルドした `.wasm` をファイルから読み込んでおく。
// `loadWasm()` の `init()` は、読み込み済みならそのまま返る。
initSync({ module: readFileSync(resolve(__dirname, "wasm/pkg/serk_wasm_bg.wasm")) });
