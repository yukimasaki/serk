/**
 * 鍵導出の第 2 段の状態（`GET /account/master-kdf`）の検査（ADR 0012）。WebUI とブラウザ拡張で共有する。
 */
import type { ApiClient, KdfCost, MasterKdf, WrapBinding } from "../api/client";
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

/**
 * 鍵の階層の版 2 の Account Key（ADR 0017 の 1・5）。`wrapped` は今の世代の Master Key で包んだ暗号文。
 * どちらも秘密ではない（鍵そのものは Worker の WASM の鍵束にだけ置く）。
 */
export type AccountKeyRef = { id: string; wrapped: string };

/**
 * Master Key の世代と第 2 段のパラメータ。`account` は版 2 の Account Key（版 1 は `null`）。`pending` は
 * Account Key の作り直し（ADR 0019）の保留の Account Key（作り直しの途中でなければ `null` か無し）。
 */
export type MasterState = {
  generation: number;
  kdf: MasterKdf | null;
  account: AccountKeyRef | null;
  pending?: AccountKeyRef | null;
};

/**
 * Vault Key のラップを書く要求に付ける欄（版 1 は世代、版 2 は Account Key の ID）。作り直しのあいだは、
 * サーバは保留の Account Key の ID だけを受け付ける（ADR 0019 の 3）。
 */
export function wrapBinding(master: MasterState): WrapBinding {
  if (master.account === null) return { master_key_generation: master.generation };
  return { key_hierarchy: 2, account_key_id: (master.pending ?? master.account).id };
}

/** 同じ鍵の階層（版と Account Key の ID）か。 */
export function sameHierarchy(a: MasterState, b: MasterState): boolean {
  return (a.account?.id ?? null) === (b.account?.id ?? null);
}

/** Account Key の ID（16 バイトの乱数の小文字の 16 進）の形。 */
const ACCOUNT_KEY_ID = /^[0-9a-f]{32}$/;

export const COST_LOWERED = "サーバが返した鍵導出のコストが、今の値より低くなっています。";
export const KEY_SETTINGS_ROLLED_BACK =
  "サーバが返した鍵の設定が、このセッションで確かめたものより古くなっています。サーバの管理者に確かめてください。";

/**
 * ロック解除で受け取った状態が、ロックの前に確かめた状態からの巻き戻しか（ADR 0017 の 1）。
 * 版 2 から版 1 に戻った・Account Key の ID が変わった・Master Key の世代が下がったら巻き戻しとみなす。
 * 版 1 から版 2 への切り替え（ほかの端末が行う）と、世代が進むことは受け入れる。Account Key の ID は、
 * ロックの前に見ていた作り直しの保留の ID に変わる（作り直しが確定した。ADR 0019 の 5）ときだけ受け入れる。
 */
export function isKeySettingsRollback(previous: MasterState, next: MasterState): boolean {
  if (next.generation < previous.generation) return true;
  if (previous.account === null) return false;
  if (next.account === null) return true;
  return next.account.id !== previous.account.id && next.account.id !== previous.pending?.id;
}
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
  const account = readAccountKey(res, generation);
  return { generation, kdf: res.master_kdf, target, account, pending: readPendingAccountKey(res, account) };
}

/**
 * Account Key の作り直しの保留の Account Key（ADR 0019 の 5）。版 2 のアカウントでだけ受け付け、ID は今の
 * Account Key と違う。作り直しを返さない古いサーバでは `null`。
 */
function readPendingAccountKey(
  res: { pending_account_key_id?: string | null; pending_wrapped_account_key?: string | null },
  account: AccountKeyRef | null,
): AccountKeyRef | null {
  const id = res.pending_account_key_id ?? null;
  const wrapped = res.pending_wrapped_account_key ?? null;
  if (id === null && wrapped === null) return null;
  if (
    account === null ||
    typeof id !== "string" ||
    !ACCOUNT_KEY_ID.test(id) ||
    id === account.id ||
    typeof wrapped !== "string" ||
    wrapped === ""
  ) {
    throw new UserError(HIERARCHY_UNSUPPORTED);
  }
  return { id, wrapped };
}

/** 鍵の階層の版（ADR 0017 の 1）。版を返さない古いサーバは版 1。版 2 は第 2 段の上にだけ置く（世代 1 以上）。 */
function readAccountKey(
  res: { key_hierarchy?: number; account_key_id?: string | null; wrapped_account_key?: string | null },
  generation: number,
): AccountKeyRef | null {
  const version = res.key_hierarchy ?? 1;
  if (version === 1) return null;
  const id = res.account_key_id;
  const wrapped = res.wrapped_account_key;
  if (
    version !== 2 ||
    generation < 1 ||
    typeof id !== "string" ||
    !ACCOUNT_KEY_ID.test(id) ||
    typeof wrapped !== "string" ||
    wrapped === ""
  ) {
    throw new UserError(HIERARCHY_UNSUPPORTED);
  }
  return { id, wrapped };
}

export const HIERARCHY_UNSUPPORTED = "サーバが返した鍵の設定を、このクライアントでは読めません。";
