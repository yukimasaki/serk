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
  /**
   * 高機密の Vault の印（#125）。印を足す前の Vault には無い（偽として読む）。画面の印と、常駐エージェントの
   * ポリシーを作る元にだけ使う（守りの判定はポリシーで行う。ADR 0004）。
   */
  sensitive?: boolean;
};

/** Vault に高機密の印が付いているか。 */
export function isSensitiveVault(meta: VaultMetadata | null | undefined): boolean {
  return meta?.sensitive === true;
}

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
  { value: "login", label: "ログイン" },
  { value: "card", label: "カード" },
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

/** ログインの種類の既定のフィールド（ユーザー名・パスワード・URL）。URL は型 url のフィールドを足せば複数持てる。 */
function loginSections(): Section[] {
  return [
    {
      name: "",
      fields: [
        { name: "username", value: "", type: "text", protected: false },
        { name: "password", value: "", type: "hidden", protected: false },
        { name: "url", value: "", type: "url", protected: false },
      ],
    },
  ];
}

/**
 * カードの種類の既定のフィールド。番号とセキュリティコードは hidden（詳細で伏せ字にし、
 * ［表示］と［コピー］を出す）。有効期限は月と年を分けて持つ（取り込みの値を変えないため）。
 */
function cardSections(): Section[] {
  return [
    {
      name: "",
      fields: [
        { name: "cardholder", value: "", type: "text", protected: false },
        { name: "brand", value: "", type: "text", protected: false },
        { name: "number", value: "", type: "hidden", protected: false },
        { name: "exp_month", value: "", type: "text", protected: false },
        { name: "exp_year", value: "", type: "text", protected: false },
        { name: "security_code", value: "", type: "hidden", protected: false },
      ],
    },
  ];
}

/** 種類を切り替えたときの、まだ何も入力していないフィールドの並び。 */
export function sectionsForKind(kind: string): Section[] {
  if (kind === "login") return loginSections();
  if (kind === "card") return cardSections();
  return emptyPayload().sections;
}

/** フィールドの並びが、その種類の既定のまま（名前・型・値を 1 つも変えていない）か。種類を切り替えて並びを差し替えてよいかの判定に使う。 */
export function isUntouched(sections: Section[], kind: string): boolean {
  return JSON.stringify(sections) === JSON.stringify(sectionsForKind(kind));
}
