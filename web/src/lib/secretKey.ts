/**
 * Secret Key（128bit）の表記。
 *
 * 規則（RFC 4648 の base32、26 文字、5 文字ずつ `-` で区切る。入力では区切り・空白・小文字を読む）は
 * `serk-core` にだけあり、ここでは `serk-wasm` の関数を呼ぶ。CLI と同じ実装なので、どちらで作った
 * Secret Key もそのまま読める。呼ぶ前に `loadWasm()` で WASM を読み込んでおくこと。
 */
import { format_secret_key, parse_secret_key } from "../wasm";

/** 16 バイトを `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X` の形にする。長さが違えば例外。 */
export function formatSecretKey(bytes: Uint8Array): string {
  return format_secret_key(bytes);
}

/**
 * 入力された Secret Key を 16 バイトに戻す。形が違えば `null`。
 * 返したバッファは、使い終わったら `fill(0)` すること。
 */
export function parseSecretKey(text: string): Uint8Array | null {
  return parse_secret_key(text) ?? null;
}
