/**
 * `serk-wasm`（`scripts/build-wasm.sh` が `src/wasm/pkg` に出力する）の読み込み。
 *
 * 鍵は `Keyring` の中（WASM メモリ）にだけ置き、JavaScript には渡さない。
 */
import init, { Keyring, format_secret_key, generate_secret_key, parse_secret_key } from "./pkg/serk_wasm.js";

export { Keyring, format_secret_key, generate_secret_key, parse_secret_key };

/** WASM の読み込みに失敗した（通信の失敗など）。もう一度呼べば読み込み直す。 */
export class WasmLoadError extends Error {
  constructor() {
    super("読み込みに失敗しました。もう一度お試しください。");
    this.name = "WasmLoadError";
  }
}

/**
 * `load` を一度だけ呼ぶ関数を作る。成功した結果は使い回し、失敗したら覚えておかずに、
 * 次の呼び出しで読み込み直す（一時的な通信の失敗のあと、同じタブで続けられるように）。
 */
export function cachedLoader(load: () => Promise<unknown>): () => Promise<void> {
  let loading: Promise<void> | null = null;
  return () => {
    loading ??= load().then(
      () => undefined,
      () => {
        loading = null;
        throw new WasmLoadError();
      },
    );
    return loading;
  };
}

/** WASM を読み込む（成功したら一度だけ）。 */
export const loadWasm = cachedLoader(() => init());
