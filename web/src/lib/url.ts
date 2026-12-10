/**
 * リンクにしてよい URL（`http:`・`https:` で、空白・制御文字・書式文字の無いもの）なら、`new URL()` で整えた
 * href を返す。でなければ `null`（#221）。
 *
 * `ms-settings:` のように OS のアプリを起こすスキームや、`javascript:`・`data:` はリンクにしない。
 * 取り込んだ書き出しのファイルや、サーバの応答から来た URL にも使う。WebUI と拡張で同じ規則にする。
 */
export function linkableUrl(value: string | null | undefined): string | null {
  if (value === null || value === undefined || value === "") return null;
  // 空白（U+00A0 などの Unicode の空白を含む）・制御文字・書式文字を含む値は文字で出す。
  if (/[\s\p{Cc}\p{Cf}\p{Z}]/u.test(value)) return null;
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return null;
  }
  return parsed.protocol === "https:" || parsed.protocol === "http:" ? parsed.href : null;
}
