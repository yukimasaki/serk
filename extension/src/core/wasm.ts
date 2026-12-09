/**
 * service worker で serk-wasm を読み込む。
 *
 * バインディングと `.wasm` は WebUI と同じ `web/src/wasm/pkg` のもの（`bun run wasm` がビルドする）。
 * `.wasm` はビルドで拡張に同梱し、`chrome.runtime.getURL` の URL で読む。
 */
import init from "@web/wasm/pkg/serk_wasm.js";

let loading: Promise<void> | null = null;

/** `url` の `.wasm` を一度だけ読み込む。失敗したら、次の呼び出しで読み込み直す。 */
export function loadWasm(url: string): Promise<void> {
  loading ??= init({ module_or_path: url }).then(
    () => undefined,
    (err: unknown) => {
      loading = null;
      throw err;
    },
  );
  return loading;
}
