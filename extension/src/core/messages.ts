/**
 * ポップアップと service worker のあいだのメッセージ。
 *
 * service worker は、拡張のページ（ポップアップ）からのメッセージだけを受け付ける。ページの
 * JavaScript や content script（#111 で足す）からのメッセージは、この経路では受けない。
 * 応答には鍵も、アイテムの値（パスワードなど）も入れない。
 */

export type LoginRequest = {
  type: "login";
  serverUrl: string;
  email: string;
  password: string;
  /** 置いてある Secret Key を使うときは `null`。 */
  secretKey: string | null;
  /** Secret Key をこの端末に置く。 */
  storeSecretKey: boolean;
  /** 出す Vault を選び直す（`false` なら、選んである Vault で拡張用のセッションを発行し直す）。 */
  reselect: boolean;
};

export type Request =
  | { type: "getState" }
  | LoginRequest
  | { type: "select"; vaultIds: string[] }
  | { type: "cancelSelect" }
  | { type: "unlock"; password: string; secretKey: string | null }
  | { type: "lock" }
  | { type: "sync" }
  | { type: "logout" }
  | { type: "setAutoLock"; minutes: number };

export type Status = "signedOut" | "needsLogin" | "locked" | "selecting" | "unlocked";

export type VaultView = {
  id: string;
  /** 復号できなければ `null`。 */
  name: string | null;
  itemCount: number;
  /** `needsUnlock`：鍵が替わった（ローテーション）ので解錠し直す。`rollback`：サーバが古い鍵を返した。 */
  state: "ok" | "needsUnlock" | "rollback" | "missing";
};

export type ItemView = {
  vaultId: string;
  id: string;
  title: string;
  kind: string;
};

export type CandidateView = {
  id: string;
  name: string | null;
  selected: boolean;
};

export type View = {
  status: Status;
  serverUrl: string | null;
  email: string | null;
  secretKeyStored: boolean;
  autoLockMinutes: number;
  /** 選ぶ画面の Vault（`selecting` のときだけ）。 */
  candidates: CandidateView[];
  vaults: VaultView[];
  items: ItemView[];
  notices: string[];
  syncing: boolean;
};

export type Response = { ok: true; view: View } | { ok: false; error: string; view: View };

/** メッセージの送り手が、この拡張のページ（ポップアップ）か。 */
export function isTrustedSender(
  sender: { id?: string; url?: string; origin?: string },
  extensionId: string,
  extensionOrigin: string,
): boolean {
  if (sender.id !== extensionId) return false;
  // content script の送り手は、ページの URL を持つ。拡張のページだけが拡張の origin を持つ。
  const url = sender.url ?? "";
  return url.startsWith(`${extensionOrigin}/`) && (sender.origin === undefined || sender.origin === extensionOrigin);
}

/** 受け取ったメッセージの形を確かめる。違えば `null`。 */
export function parseRequest(value: unknown): Request | null {
  if (typeof value !== "object" || value === null) return null;
  const r = value as Record<string, unknown>;
  const str = (v: unknown) => typeof v === "string";
  const strOrNull = (v: unknown) => v === null || typeof v === "string";
  switch (r.type) {
    case "getState":
    case "cancelSelect":
    case "lock":
    case "sync":
    case "logout":
      return { type: r.type };
    case "login":
      if (!str(r.serverUrl) || !str(r.email) || !str(r.password) || !strOrNull(r.secretKey)) return null;
      if (typeof r.storeSecretKey !== "boolean" || typeof r.reselect !== "boolean") return null;
      return r as unknown as LoginRequest;
    case "select":
      if (!Array.isArray(r.vaultIds) || !r.vaultIds.every(str)) return null;
      return { type: "select", vaultIds: r.vaultIds as string[] };
    case "unlock":
      if (!str(r.password) || !strOrNull(r.secretKey)) return null;
      return { type: "unlock", password: r.password as string, secretKey: r.secretKey as string | null };
    case "setAutoLock":
      if (typeof r.minutes !== "number") return null;
      return { type: "setAutoLock", minutes: r.minutes };
    default:
      return null;
  }
}
