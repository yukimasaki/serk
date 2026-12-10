/**
 * リンクにしてよい URL（`http:`・`https:` で、空白と制御文字の無いもの）なら、`new URL()` で整えた
 * href を返す。でなければ `null`（#221）。
 *
 * `ms-settings:` のように OS のアプリを起こすスキームや、`javascript:`・`data:` はリンクにしない。
 * 取り込んだ書き出しのファイルや、サーバの応答から来た URL にも使う。WebUI と拡張で同じ規則にする。
 */
export function linkableUrl(value: string | null | undefined): string | null {
  if (value === null || value === undefined || value === "") return null;
  for (const c of value) {
    const code = c.charCodeAt(0);
    if (code <= 0x20 || code === 0x7f) return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return null;
  }
  return parsed.protocol === "https:" || parsed.protocol === "http:" ? parsed.href : null;
}
