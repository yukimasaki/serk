/**
 * `serk-wasm`（`scripts/build-wasm.sh` が `src/wasm/pkg` に出力する）の読み込み。
 *
 * 鍵は `Keyring` の中（WASM メモリ）にだけ置き、JavaScript には渡さない。
 */
import init, {
  AccountEncryptionBinding,
  KdfFirstStage,
  Keyring,
  WebuiPairing,
  check_base_kdf_cost,
  check_master_kdf_cost,
  format_recovery_key,
  generate_recovery_key,
  is_item_url,
  is_recovery_key_text,
  parse_recovery_key,
  recovery_auth_key,
  generate_key_id,
  format_secret_key,
  generate_master_kdf_salt,
  generate_secret_key,
  master_kdf_cost_min,
  parse_secret_key,
  prf_unlock_input,
  totp_code,
} from "./pkg/serk_wasm.js";

export {
  AccountEncryptionBinding,
  KdfFirstStage,
  Keyring,
  WebuiPairing,
  check_base_kdf_cost,
  check_master_kdf_cost,
  format_recovery_key,
  generate_recovery_key,
  is_item_url,
  is_recovery_key_text,
  parse_recovery_key,
  recovery_auth_key,
  generate_key_id,
  format_secret_key,
  generate_master_kdf_salt,
  generate_secret_key,
  master_kdf_cost_min,
  parse_secret_key,
  prf_unlock_input,
  totp_code,
};

/** WASM の読み込みに失敗した（通信の失敗など）。もう一度呼べば読み込み直す。 */
export class WasmLoadError extends Error {
  constructor() {
    super("読み込みに失敗しました。もう一度お試しください。");
    this.name = "WasmLoadError";
  }
}

/**
 * 鍵導出（Argon2id）の作業領域を、この端末のブラウザで確保できなかった（WASM のメモリが足りない、
 * Worker がメモリ不足で止まった）。アカウントのコストが、この端末で開ける範囲を超えている。
 */
export class KdfUnavailableError extends Error {
  constructor() {
    super("このデバイスのブラウザではメモリが足りず、このアカウントを開けません。");
    this.name = "KdfUnavailableError";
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
