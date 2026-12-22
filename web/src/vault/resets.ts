/**
 * 端末の控え（Account Key の ID の控え、確認済みの版の控え）に付ける「確認の番号」（ADR 0019 の 7-1）。
 *
 * 利用者がサーバの復元を確認するたびに 1 つ進む（無ければ 0）。控えを合わせると、捨てた ID は足され、版は
 * 大きいほうが残るので、確認の前の控えを持つほかのタブや写しと合わせると、確認の結果が消える。そこで、
 * 番号が違う控えどうしは合わせず、大きいほうだけを使う。WebUI とブラウザ拡張で同じ関数を使う。
 */

/** 保存した値から番号を読む。無い・形の違う値は 0。 */
export function readResets(value: unknown): number {
  return Number.isSafeInteger(value) && (value as number) > 0 ? (value as number) : 0;
}

/**
 * 手元の控え `mine` と、読んだ控え `stored` から、これから使う控えを決める。
 *
 * - 番号が同じ：`merge` で合わせる
 * - `stored` のほうが大きい：手元を捨てて `stored` に替える
 * - `stored` のほうが小さい：`stored` を捨てる（次の保存で手元のものに替わる）
 */
export function syncByResets<T extends { resets: number }>(mine: T, stored: T, merge: (mine: T, stored: T) => T): T {
  if (stored.resets > mine.resets) return stored;
  if (stored.resets < mine.resets) return mine;
  return merge(mine, stored);
}

/** 次の確認の番号。控えのうち、いちばん大きい番号の次。 */
export function nextResets(...records: { resets: number }[]): number {
  return Math.max(0, ...records.map((r) => r.resets)) + 1;
}
