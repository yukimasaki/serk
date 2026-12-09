import { isSearchableField, type Field, type ItemPayload } from "../../vault/types";

/**
 * 一覧の行のタイトルの横に出す補足（ユーザー名・ホスト名など）。秘密の型の値は出さない
 * （検索の対象にしてよい型だけから選ぶ）。
 */
export function itemSubtitle(payload: ItemPayload): string {
  for (const section of payload.sections) {
    for (const field of section.fields) {
      if (isSearchableField(field) && field.type !== "multiline" && field.value.trim() !== "") return field.value.trim();
    }
  }
  return "";
}

/**
 * 一覧の行の［コピー］と、キーボードの C でコピーするフィールド。パスワード（`hidden`）を先に選び、
 * 無ければ値のある最初のテキストか URL。ワンタイムパスワードのセットアップキーや SSH の秘密鍵は、黙ってコピーしない。
 * 値はここでは読まず、押したときだけ読む。
 */
export function primaryCopyField(payload: ItemPayload): Field | null {
  const fields = payload.sections.flatMap((s) => s.fields).filter((f) => f.value !== "");
  return (
    fields.find((f) => f.type === "hidden") ?? fields.find((f) => isSearchableField(f) && f.type !== "multiline") ?? null
  );
}

/** 一覧の行の更新日時。今日なら時刻、今年なら月日、それより前なら年月日。 */
export function formatShortTime(ms: number, now = Date.now()): string {
  const d = new Date(ms);
  const n = new Date(now);
  const pad = (v: number) => String(v).padStart(2, "0");
  if (d.toDateString() === n.toDateString()) return `${pad(d.getHours())}:${pad(d.getMinutes())}`;
  if (d.getFullYear() === n.getFullYear()) return `${pad(d.getMonth() + 1)}/${pad(d.getDate())}`;
  return `${d.getFullYear()}/${pad(d.getMonth() + 1)}/${pad(d.getDate())}`;
}

/** タグごとの件数を、多い順（同じなら名前の順）に並べる。 */
export function tagCounts(payloads: (ItemPayload | null)[]): [string, number][] {
  const counts = new Map<string, number>();
  for (const p of payloads) {
    for (const t of new Set(p?.tags ?? [])) counts.set(t, (counts.get(t) ?? 0) + 1);
  }
  return [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0], "ja"));
}
