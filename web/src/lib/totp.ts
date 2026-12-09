/**
 * ワンタイムパスワード（TOTP）の今のコード。コードを作る処理は `serk-core`（WASM の `totp_code`）にだけあり、
 * CLI と同じ答えになる。セットアップキーもコードもサーバには送らない。呼ぶ前に `loadWasm()` で WASM を読み込んでおくこと。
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

/** コードを作れたか。作れなければ、読めなかった理由の文（値は含まない）。 */
export type TotpResult = ({ ok: true } & TotpCode) | { ok: false; reason: string };

/**
 * フィールドの値（`otpauth://` の URI か、Base32 のセットアップキー）から、`nowMs` の時点のコードを作る。
 * 値を読めなければ、WASM が返す理由の文を返す。理由の文は `serk-core` の固定の文だけで組み立てられ、値を含まない。
 */
export function totpCode(value: string, nowMs: number): TotpResult {
  try {
    return { ok: true, ...(totp_code(value, nowMs / 1000) as TotpCode) };
  } catch (e) {
    // WASM の panic（RuntimeError）の文は利用者に意味が無いので、既定の文にする。
    const fromWasm = e instanceof Error && e.name !== "RuntimeError";
    return { ok: false, reason: fromWasm ? e.message : "ワンタイムパスワードのセットアップキーを読めません" };
  }
}

/** 画面に出すときの区切り（6 桁は 3・3、8 桁は 4・4）。コピーする値には区切りを入れない。 */
export function groupCode(code: string): string {
  const half = Math.floor(code.length / 2);
  return `${code.slice(0, half)} ${code.slice(half)}`;
}
