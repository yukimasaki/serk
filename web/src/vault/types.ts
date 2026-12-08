/** フィールドの型（`serk-core` の `FieldType`）。未知の型も文字列のまま保つ。 */
export type FieldType = "text" | "hidden" | "url" | "totp" | "multiline" | "ssh_key" | (string & {});

export type Field = {
  name: string;
  value: string;
  type: FieldType;
  protected: boolean;
};

export type Section = {
  name: string;
  fields: Field[];
};

/** 暗号化されるアイテム本体（`serk-core` の `ItemPayload`）。 */
export type ItemPayload = {
  schema_version: number;
  kind: string;
  title: string;
  tags: string[];
  notes: string;
  sections: Section[];
};

export type VaultMetadata = {
  name: string;
  description: string;
};

export const ITEM_SCHEMA_VERSION = 1;

/** 値を画面で伏せ字にし、検索の対象から外す型。 */
const SECRET_TYPES = new Set<string>(["hidden", "totp", "ssh_key"]);
/** 中身を検索してよい型（既知の、秘密でない型だけ）。 */
const SEARCHABLE_TYPES = new Set<string>(["text", "url", "multiline"]);

export function isSecretField(field: Field): boolean {
  return SECRET_TYPES.has(field.type) || !SEARCHABLE_TYPES.has(field.type);
}

export function isSearchableField(field: Field): boolean {
  return SEARCHABLE_TYPES.has(field.type);
}

export const FIELD_TYPES: { value: FieldType; label: string }[] = [
  { value: "text", label: "テキスト" },
  { value: "hidden", label: "パスワード" },
  { value: "url", label: "URL" },
  { value: "multiline", label: "複数行テキスト" },
  { value: "totp", label: "ワンタイムパスワード" },
  { value: "ssh_key", label: "SSH 鍵" },
];

export const ITEM_KINDS: { value: string; label: string }[] = [
  { value: "secret_bundle", label: "シークレット" },
  { value: "api_credential", label: "API 認証情報" },
  { value: "ssh_key", label: "SSH 鍵" },
  { value: "recovery", label: "リカバリーコード" },
];

export function kindLabel(kind: string): string {
  return ITEM_KINDS.find((k) => k.value === kind)?.label ?? kind;
}

export function emptyPayload(): ItemPayload {
  return {
    schema_version: ITEM_SCHEMA_VERSION,
    kind: "secret_bundle",
    title: "",
    tags: [],
    notes: "",
    sections: [{ name: "", fields: [{ name: "", value: "", type: "hidden", protected: false }] }],
  };
}
