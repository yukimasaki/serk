/**
 * ワンタイムパスワード（TOTP）の今のコード。コードを作る処理は `serk-core`（WASM の `totp_code`）にだけあり、
 * CLI と同じ答えになる。シードもコードもサーバには送らない。呼ぶ前に `loadWasm()` で WASM を読み込んでおくこと。
 */
import { totp_code } from "../wasm";

export type TotpCode = {
  /** `digits` 桁の数字（先頭の 0 も含める） */
  code: string;
  /** 次のコードに替わるまでの秒数（1〜`period`） */
  remaining: number;
  /** コードが替わる間隔（秒） */
  period: number;
};

/**
 * フィールドの値（`otpauth://` の URI か、Base32 のシード）から、`nowMs` の時点のコードを作る。
 * 値を読めなければ `null`（理由の文はシードを含まないが、画面には出さない）。
 */
export function totpCode(value: string, nowMs: number): TotpCode | null {
  try {
    return totp_code(value, nowMs / 1000) as TotpCode;
  } catch {
    return null;
  }
}

/** 画面に出すときの区切り（6 桁は 3・3、8 桁は 4・4）。コピーする値には区切りを入れない。 */
export function groupCode(code: string): string {
  const half = Math.floor(code.length / 2);
  return `${code.slice(0, half)} ${code.slice(half)}`;
}
