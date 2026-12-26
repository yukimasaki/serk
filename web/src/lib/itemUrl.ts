/**
 * ログインのアイテムの URL が、拡張の自動入力の照合に使えない値か（ADR 0014 の 3）。空の値は `false`。
 *
 * 判定は `serk-core` にだけあり、拡張の照合と同じものを使う。前後の空白は、拡張と同じく除いてから確かめる。
 * 呼ぶ前に `loadWasm()` で WASM を読み込んでおくこと。
 */
import { is_item_url } from "../wasm";

export function isUnusableItemUrl(value: string): boolean {
  const url = value.trim();
  return url !== "" && !is_item_url(url);
}
