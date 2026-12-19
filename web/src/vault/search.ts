import { isSearchableField, kindLabel, type ItemPayload } from "./types";

/** 検索語を正規化する（大文字・小文字と全角・半角の違いを無視する）。 */
function normalize(text: string): string {
  return text.normalize("NFKC").toLowerCase();
}

/**
 * 検索の対象にする文字列。秘密の型のフィールドの値は入れない。種類の表示名（「カード」など）も
 * 入れるので、一覧を種類で絞り込める。
 */
export function searchableText(payload: ItemPayload): string {
  const parts: string[] = [payload.title, payload.notes, kindLabel(payload.kind), ...payload.tags];
  for (const section of payload.sections) {
    parts.push(section.name);
    for (const field of section.fields) {
      parts.push(field.name);
      if (isSearchableField(field)) parts.push(field.value);
    }
  }
  return normalize(parts.join("\n"));
}

/** 空白で区切った語がすべて含まれるか。 */
export function matches(index: string, query: string): boolean {
  const terms = normalize(query).split(/\s+/).filter(Boolean);
  return terms.every((t) => index.includes(t));
}
