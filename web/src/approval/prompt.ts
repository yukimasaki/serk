// 承認ウィンドウの中身の型（#414）。Rust の `ConfirmText`（crates/serk-win-agent/src/confirm_text.rs）と同じ形。
// 文は読み取らない。項目を足す・変えるときは、Rust の側と、見本（screens.fixture.json。Rust のテストが書き出す）も変わる。

export type Peer = { origin: string | null; account_id: string };

export type VaultChange = "added" | "removed" | "unchanged";

export type PromptVault = {
  id: string;
  name: string | null;
  /** 名前が CLI の申告か、承認していないポリシーのもの。 */
  name_unverified: boolean;
  /** 名前に ID らしい長い英数字がある。 */
  name_alert: boolean;
  change: VaultChange | null;
  sensitive: boolean;
  effects: string[];
};

export type VaultGroup = {
  label: string | null;
  peer: Peer | null;
  vaults: PromptVault[];
  /** 省略した件数。 */
  more: number;
  /** ［詳細］に入れるか。 */
  folded: boolean;
};

export type PromptItem = { label: string; value: string; mono: boolean };

export type Prompt = {
  operation: string;
  heading: string;
  /** Vault の一覧より上に出す項目。 */
  lead_items: PromptItem[];
  vaults: VaultGroup[];
  code: string | null;
  /** CLI の申告（未確認）。 */
  command: { command: string | null; reason: string | null; pid: number | null } | null;
  requester: { kind: string; label: string; peer: Peer | null; verified_pid: number | null } | null;
  items: PromptItem[];
  notices: string[];
  details: PromptItem[];
  approve_label: string;
  timed: { label: string; scope: string; caution: string } | null;
};

type Check = (v: unknown) => boolean;

const text: Check = (v) => typeof v === "string";
const flag: Check = (v) => typeof v === "boolean";
const count: Check = (v) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const optional =
  (check: Check): Check =>
  (v) =>
    v === null || check(v);
const list =
  (check: Check): Check =>
  (v) =>
    Array.isArray(v) && v.every(check);
/** 項目に過不足があれば断る（知らない項目を、出さずに承認させない）。 */
const shape =
  (fields: Record<string, Check>): Check =>
  (v) =>
    typeof v === "object" &&
    v !== null &&
    Object.keys(v).length === Object.keys(fields).length &&
    Object.entries(fields).every(([key, check]) => Object.hasOwn(v, key) && check((v as Record<string, unknown>)[key]));

const peer = shape({ origin: optional(text), account_id: text });
const item = shape({ label: text, value: text, mono: flag });
const vault = shape({
  id: text,
  name: optional(text),
  name_unverified: flag,
  name_alert: flag,
  change: optional((v) => v === "added" || v === "removed" || v === "unchanged"),
  sensitive: flag,
  effects: list(text),
});
const prompt = shape({
  operation: text,
  heading: text,
  lead_items: list(item),
  vaults: list(shape({ label: optional(text), peer: optional(peer), vaults: list(vault), more: count, folded: flag })),
  code: optional(text),
  command: optional(shape({ command: optional(text), reason: optional(text), pid: optional(count) })),
  requester: optional(shape({ kind: text, label: text, peer: optional(peer), verified_pid: optional(count) })),
  items: list(item),
  notices: list(text),
  details: list(item),
  approve_label: text,
  timed: optional(shape({ label: text, scope: text, caution: text })),
});

export function isPrompt(v: unknown): v is Prompt {
  return prompt(v);
}
