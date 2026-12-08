/**
 * `serk-wasm`（`scripts/build-wasm.sh` が `src/wasm/pkg` に出力する）の読み込み。
 *
 * 鍵は `Keyring` の中（WASM メモリ）にだけ置き、JavaScript には渡さない。
 */
import init, { Keyring, generate_secret_key } from "./pkg/serk_wasm.js";

export { Keyring, generate_secret_key };

let loading: Promise<void> | null = null;

/** WASM を一度だけ読み込む。 */
export function loadWasm(): Promise<void> {
  loading ??= init().then(() => undefined);
  return loading;
}
