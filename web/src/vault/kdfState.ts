/**
 * 鍵導出の第 2 段の状態（`GET /account/master-kdf`）の検査（ADR 0012）。WebUI とブラウザ拡張で共有する。
 */
import type { ApiClient, KdfCost, MasterKdf } from "../api/client";
import { fromBase64Url } from "../lib/encoding";
import { costChecks } from "./kdfPolicy";

/** 利用者に出してよい文のエラー（秘密の値を含めない）。 */
export class UserError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UserError";
  }
}

export const SALT_BYTES = 16;

export type MasterState = { generation: number; kdf: MasterKdf | null };

export const COST_LOWERED = "サーバが返した鍵導出のコストが、今の値より低くなっています。";
export const COST_OUT_OF_RANGE = "サーバが返した鍵導出のコストが、このクライアントが対応する範囲の外です。";

export function isCost(value: unknown): value is KdfCost {
  if (typeof value !== "object" || value === null) return false;
  const c = value as Record<string, unknown>;
  return [c.memory_kib, c.iterations, c.parallelism].every((v) => Number.isInteger(v));
}

/** 第 2 段のパラメータの形と範囲を確かめる（ソルトは 16 バイト）。 */
export function validMasterKdf(value: unknown): value is MasterKdf {
  if (!isCost(value) || !costChecks().master(value)) return false;
  const salt = (value as { salt?: unknown }).salt;
  if (typeof salt !== "string") return false;
  try {
    return fromBase64Url(salt).byteLength === SALT_BYTES;
  } catch {
    return false;
  }
}

/**
 * `GET /account/master-kdf` を取り、第 2 段のパラメータを `serk-core` の範囲で検査する。範囲の外なら
 * 導出しない。目標が範囲の外なら、目標が無いものとして扱う（切り替えずに今の値のまま使う）。
 */
export async function readMasterState(api: ApiClient): Promise<MasterState & { target: KdfCost | null }> {
  const res = await api.masterKdf();
  const generation = res.master_key_generation;
  if (!Number.isInteger(generation) || generation < 0) throw new UserError(COST_OUT_OF_RANGE);
  // 世代 0 は v1（第 2 段なし）だけ、第 2 段を持つアカウントは世代 1 以上（ADR 0012 の 3 節）。
  if (generation === 0 ? res.master_kdf !== null : !validMasterKdf(res.master_kdf)) {
    throw new UserError(COST_OUT_OF_RANGE);
  }
  const target =
    isCost(res.master_kdf_target) && costChecks().master(res.master_kdf_target) ? res.master_kdf_target : null;
  return { generation, kdf: res.master_kdf, target };
}
