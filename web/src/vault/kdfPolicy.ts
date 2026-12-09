/**
 * 鍵導出のコストの検査（ADR 0012 の 2-2・4 節）。
 *
 * 範囲は `serk-core` の定数にだけあり、CLI・サーバと同じ値で検査する（`serk-wasm` の
 * `check_base_kdf_cost`・`check_master_kdf_cost`）。下限はサーバが値を下げて弱い鍵を作らせることを、
 * 上限はサーバが極端なメモリを要求して端末を止めることを防ぐ。
 *
 * テストは軽いコストで鍵を導出するので、`setCostChecksForTests` で範囲を差し替える。
 */
import type { KdfCost } from "../api/client";
import { check_base_kdf_cost, check_master_kdf_cost } from "../wasm";

export type CostChecks = {
  /** 第 1 段（`kdf-params` の応答）のコストが範囲に収まる。 */
  base: (cost: KdfCost) => boolean;
  /** 第 2 段（`master-kdf`・`registration-params` の応答）のコストが範囲に収まる。 */
  master: (cost: KdfCost) => boolean;
};

function passes(check: (m: number, t: number, p: number) => void, cost: KdfCost): boolean {
  const { memory_kib: m, iterations: t, parallelism: p } = cost;
  if (![m, t, p].every((v) => Number.isInteger(v) && v >= 0 && v <= 0xffff_ffff)) return false;
  try {
    check(m, t, p);
    return true;
  } catch {
    return false;
  }
}

/** `serk-core` の範囲で検査する（WASM は読み込み済みであること）。 */
export const WASM_COST_CHECKS: CostChecks = {
  base: (cost) => passes(check_base_kdf_cost, cost),
  master: (cost) => passes(check_master_kdf_cost, cost),
};

let current: CostChecks = WASM_COST_CHECKS;

export function costChecks(): CostChecks {
  return current;
}

/** テストだけで使う。`null` で `serk-core` の範囲に戻す。 */
export function setCostChecksForTests(checks: CostChecks | null): void {
  current = checks ?? WASM_COST_CHECKS;
}

/** メモリ・反復回数・並列度のどれも `b` 以上（`serk-core` の `KdfCost::at_least` と同じ）。 */
export function atLeast(a: KdfCost, b: KdfCost): boolean {
  return a.memory_kib >= b.memory_kib && a.iterations >= b.iterations && a.parallelism >= b.parallelism;
}

export function sameCost(a: KdfCost, b: KdfCost): boolean {
  return a.memory_kib === b.memory_kib && a.iterations === b.iterations && a.parallelism === b.parallelism;
}
