// 承認の画面の本文を、表の行に分ける（#67。設計は docs/design/67-webview2-approval.md の 6-2）。
//
// Rust の `show` の `lines` は、`ConfirmText::body` を改行で分けたもの。行の多くは、Rust が固定の名前で
// 書いた「名前: 値」（`Vault: 本番（prod）`、`操作: 読み取り`）なので、最初の「: 」で名前と値に分ける。
// 名前の部分は Rust の固定の文字列で、値（Vault の名前・申告など）より前にあるので、値に「: 」が
// 入っていても最初の「: 」は名前の区切りになる。「: 」の無い行（解錠の説明など）は文のまま出す。
// 空の行は、表のまとまりの区切り。メッセージの形と Rust の側は変えない。

/** 本文の 1 行。 */
export type BodyRow = { kind: "field"; label: string; value: string } | { kind: "text"; text: string };

/** 名前とみなす長さの上限（Rust の名前は最も長いもので 30 字ほど）。長ければ文とみなす。 */
const MAX_LABEL_CHARS = 40;
const SEPARATOR = ": ";

/** 1 行を、名前と値か、文に分ける。Vault を 1 件ずつ並べた行（`- <ID>（名前）`）は、名前に「: 」が入りうるので分けない。 */
export function parseRow(line: string): BodyRow {
  if (line.startsWith(VAULT_ITEM)) {
    return { kind: "text", text: line };
  }
  const at = line.indexOf(SEPARATOR);
  if (at > 0 && at <= MAX_LABEL_CHARS) {
    const value = line.slice(at + SEPARATOR.length);
    if (value.trim() !== "") {
      return { kind: "field", label: line.slice(0, at), value };
    }
  }
  return { kind: "text", text: line };
}

/** Vault を 1 件ずつ並べた行の頭。 */
export const VAULT_ITEM = "- ";
/** 1 行に並べた Vault の区切り（engine.rs の `VAULT_SEPARATOR`）。幅の無い文字は名前に入らない。 */
export const VAULT_SEPARATOR = "、\u200B";

/** Vault の 1 件。`id` は Vault の ID、`rest` は後ろの「（名前）」など。ID の形でなければ `id` は `null`。 */
export type VaultLabel = { id: string | null; rest: string };

/**
 * Vault を並べた値を、1 件ずつの ID と残りに分ける（engine.rs の `vault_label`）。ID は必ず先頭にあり、「（」を
 * 含まないので、名前に何が書かれていても、先頭から「（」までが ID になる。
 */
export function vaultLabels(value: string): VaultLabel[] {
  return value.split(VAULT_SEPARATOR).map((text) => {
    const m = /^([A-Za-z0-9._:-]+)((?:（| — )[^]*)?$/.exec(text);
    return m?.[1] !== undefined ? { id: m[1], rest: m[2] ?? "" } : { id: null, rest: text };
  });
}

/** 値が Vault の一覧の行か（`Vault`、`承認が要る Vault`、`…の Vault（全 N 件）` など）。 */
export function isVaultRow(label: string): boolean {
  return label === "Vault" || label === "承認が要る Vault" || /Vault（(?:全 )?\d+ 件）$/.test(label);
}

/** 行の配列を、空の行で区切ったまとまりに分ける。空のまとまりは作らない。 */
export function groupRows(lines: readonly string[]): BodyRow[][] {
  const groups: BodyRow[][] = [];
  let current: BodyRow[] = [];
  for (const line of lines) {
    if (line.trim() === "") {
      if (current.length > 0) {
        groups.push(current);
        current = [];
      }
      continue;
    }
    current.push(parseRow(line));
  }
  if (current.length > 0) {
    groups.push(current);
  }
  return groups;
}

/**
 * 高機密の Vault の承認か。Rust は、高機密の Vault の承認の見出しを「高機密 Vault の…を承認しますか」で
 * 書く（engine.rs の `vault_lines`）。見出しは Rust の固定の文字列と操作の名前だけでできていて、
 * Vault の名前や申告は入らない。見た目の印に使うだけで、承認するかには関わらない。
 */
export function isSensitive(heading: string): boolean {
  return heading.startsWith("高機密");
}
