/**
 * 端末がアカウントごとに持つ記録を、サーバが返す `account_id` で引く（ADR 0016 の 3-3）。
 *
 * 確認済みの版番号と鍵の世代（`knownRevisions.ts`）は、前はメールアドレスを鍵に置いていた。メールアドレスを
 * 変えると別のブラウザでは基準が空から始まり、手放したメールアドレスを別のアカウントが使うと、別のアカウントの
 * 基準が当たる。そこで、認証のあとに `GET /account` で取った `account_id` を鍵にする。
 *
 * サーバごとに「印」を持つ。
 *
 * - `ids`：このサーバでこの端末が知っている `account_id` の一覧（サーバごとの印）
 * - `pairs`：メールアドレス → そのメールアドレスで移した `account_id`（サーバとメールアドレスの組ごとの印）
 *
 * 印とログインのときの応答から、同期を始めてよいか、止めるかを決める（`checkAccount`）。
 * WebUI と Chrome 拡張で同じ判定を使う。置くのは ID とメールアドレスだけで、鍵や平文は置かない。
 *
 * メールアドレスの鍵の古い記録は、`account_id` の記録へ写さず、消さずに残す（ADR 0016 の 3-3「古い記録は
 * 引き継がず、残す」）。
 */
import type { AccountInfo } from "../api/client";
import type { KnownStorage } from "./knownRevisions";

/** 記録を置く場所。消す操作は省いてよい（拡張の `chrome.storage.local` の写し）。 */
export type RecordStorage = KnownStorage & Partial<Pick<Storage, "removeItem">>;

type Markers = {
  v: 1;
  ids: string[];
  pairs: Record<string, string>;
};

/** `GET /account` のあとに決めたこと。 */
export type AccountCheck =
  /** `GET /account` の無い古いサーバ。メールアドレスの鍵の記録で今のまま使い、アカウントの機能は出さない。 */
  | { kind: "legacy" }
  /** 移した印があるのに `GET /account` が無い。サーバが古い版のバックアップに戻された疑いがあるので止める。 */
  | { kind: "outdated" }
  /** 知っているアカウント。そのまま同期する。 */
  | { kind: "known"; accountId: string }
  /** このサーバで初めてログインする端末。確かめずに空の基準で始める。 */
  | { kind: "first"; accountId: string }
  /** 新しい版で最初のログイン（メールアドレスの鍵の古い記録がある）。確かめずに、空の基準で始める。 */
  | { kind: "rebuild"; accountId: string }
  /** このサーバで知らない `account_id`。確かめずに、空の基準で始める。 */
  | { kind: "newAccount"; accountId: string }
  /**
   * このメールアドレスで前にログインしたアカウントと違う。同期を止める。利用者が［この端末から削除］で
   * 前のアカウントの記録を消したら、次のログインは `newAccount` か `first` になる。
   */
  | { kind: "changed"; accountId: string };

export const SERVER_OUTDATED = "サーバのバージョンが古くなっています。管理者に確認してください。";

/** `changed` で同期を止めたときに出す文（ADR 0016 の 3-3、#226）。 */
export const ACCOUNT_CHANGED =
  "このメールアドレスのアカウントが、前回このブラウザで使ったものと違います。アカウントを作り直した場合は［このデバイスから削除］のあとにログインし直してください。心当たりがなければ、サーバの管理者に連絡してください。";

function emptyMarkers(): Markers {
  return { v: 1, ids: [], pairs: Object.create(null) as Record<string, string> };
}

function readMarkers(store: RecordStorage, key: string): Markers {
  let raw: string | null;
  try {
    raw = store.getItem(key);
  } catch {
    return emptyMarkers();
  }
  if (raw === null) return emptyMarkers();
  try {
    const parsed = JSON.parse(raw) as Partial<Markers>;
    const out = emptyMarkers();
    if (Array.isArray(parsed.ids)) out.ids = parsed.ids.filter((id): id is string => typeof id === "string");
    if (parsed.pairs && typeof parsed.pairs === "object") {
      for (const [email, id] of Object.entries(parsed.pairs)) {
        if (typeof id === "string") out.pairs[email] = id;
      }
    }
    return out;
  } catch {
    return emptyMarkers();
  }
}

function writeMarkers(store: RecordStorage, key: string, markers: Markers): void {
  store.setItem(key, JSON.stringify(markers));
}

function emailKey(email: string): string {
  return email.trim().toLowerCase();
}

/**
 * ログインのあとに、このアカウントの記録をどう扱うかを決める。
 *
 * @param info `GET /account` か、拡張の承認の応答（古いサーバでは `null`）
 * @param legacy メールアドレスの鍵の古い記録が、このメールアドレスにある（`this`）、ほかのメールアドレスに
 *   だけある（`other`）、無い（`none`）
 */
export function checkAccount(
  store: RecordStorage,
  markersKey: string,
  email: string,
  info: Pick<AccountInfo, "account_id"> | null,
  legacy: "this" | "other" | "none",
): AccountCheck {
  const markers = readMarkers(store, markersKey);
  if (info === null) return markers.ids.length > 0 ? { kind: "outdated" } : { kind: "legacy" };
  const accountId = info.account_id;
  const paired = markers.pairs[emailKey(email)];
  if (paired !== undefined && paired !== accountId) return { kind: "changed", accountId };
  if (paired === accountId || markers.ids.includes(accountId)) return { kind: "known", accountId };
  if (markers.ids.length > 0) return { kind: "newAccount", accountId };
  if (legacy === "this") return { kind: "rebuild", accountId };
  if (legacy === "other") return { kind: "newAccount", accountId };
  return { kind: "first", accountId };
}

/** このメールアドレスで最後に確かめたアカウントの ID（無ければ `null`）。 */
export function pairedAccountId(store: RecordStorage, markersKey: string, email: string): string | null {
  return readMarkers(store, markersKey).pairs[emailKey(email)] ?? null;
}

/** 確かめが済んだ（または要らない）アカウントを、印に残す。 */
export function recordAccount(store: RecordStorage, markersKey: string, email: string, accountId: string): void {
  const markers = readMarkers(store, markersKey);
  if (!markers.ids.includes(accountId)) markers.ids.push(accountId);
  markers.pairs[emailKey(email)] = accountId;
  writeMarkers(store, markersKey, markers);
}

/** メールアドレスを変えた。組の印を新しいメールアドレスに移す。 */
export function renameAccount(
  store: RecordStorage,
  markersKey: string,
  oldEmail: string,
  newEmail: string,
  accountId: string,
): void {
  const markers = readMarkers(store, markersKey);
  if (markers.pairs[emailKey(oldEmail)] === accountId) delete markers.pairs[emailKey(oldEmail)];
  markers.pairs[emailKey(newEmail)] = accountId;
  if (!markers.ids.includes(accountId)) markers.ids.push(accountId);
  writeMarkers(store, markersKey, markers);
}

/**
 * アカウントを削除した（削除の 204 を受け取った）。そのアカウントの印と、確認済みの基準を消す。`recordKeys` は、
 * 一緒に消すほかの控え（WebUI の Account Key の ID の控え）の置き場所。
 * 削除が済んだか分からないときは呼ばない（基準は、アカウントが残っていたときの巻き戻しの検出に要る）。
 */
export function forgetAccount(
  store: RecordStorage,
  markersKey: string,
  accountId: string,
  revisionsKey: string,
  ...recordKeys: string[]
): void {
  const markers = readMarkers(store, markersKey);
  markers.ids = markers.ids.filter((id) => id !== accountId);
  for (const [email, id] of Object.entries(markers.pairs)) {
    if (id === accountId) delete markers.pairs[email];
  }
  writeMarkers(store, markersKey, markers);
  for (const key of [revisionsKey, ...recordKeys]) {
    if (store.removeItem) store.removeItem(key);
    else store.setItem(key, "");
  }
}

/**
 * ［この端末から削除］（`changed`）：このメールアドレスと `accountId` の組の印を外す。ほかのメールアドレスの組が
 * まだこの ID を指していれば（メールアドレスを変えたアカウントを、新しいメールアドレスで使い続けている）、
 * ID の一覧と確認済みの基準は残す。指していなければ、一覧から外し、確認済みの基準も消す。何度呼んでも同じ結果になる。
 */
export function forgetChangedPair(
  store: RecordStorage,
  markersKey: string,
  email: string,
  accountId: string,
  revisionsKey: string,
  ...recordKeys: string[]
): void {
  const markers = readMarkers(store, markersKey);
  if (markers.pairs[emailKey(email)] === accountId) {
    delete markers.pairs[emailKey(email)];
    writeMarkers(store, markersKey, markers);
  }
  if (Object.values(markers.pairs).includes(accountId)) return;
  forgetAccount(store, markersKey, accountId, revisionsKey, ...recordKeys);
}

// ---- WebUI の置き場所（localStorage。配信元と同じ origin のサーバにつなぐので、サーバごとに分かれる） ----

/** WebUI の印の置き場所。 */
export const WEB_MARKERS_KEY = "serk.accounts";

const WEB_REVISIONS_PREFIX = "serk.accountRevisions.";

/** WebUI の、`account_id` を鍵にした確認済みの基準の置き場所。 */
export function webRevisionsKey(accountId: string): string {
  return WEB_REVISIONS_PREFIX + accountId;
}

/** WebUI の、Account Key の ID の控え（`knownAccountKeys.ts`）の置き場所。 */
export function webAccountKeysKey(accountId: string): string {
  return "serk.accountKeys." + accountId;
}

/** WebUI の、メールアドレスを鍵にした古い記録の接頭辞（`knownRevisions.ts` の `storageKey`）。 */
const WEB_LEGACY_PREFIX = "serk.knownRevisions.";

/** WebUI の localStorage に、メールアドレスを鍵にした古い記録があるか。 */
export function webLegacyRecords(store: Storage | null, email: string): "this" | "other" | "none" {
  if (!store) return "none";
  let other = false;
  try {
    const mine = WEB_LEGACY_PREFIX + email.trim().toLowerCase();
    for (let i = 0; i < store.length; i++) {
      const key = store.key(i);
      if (key === null || !key.startsWith(WEB_LEGACY_PREFIX)) continue;
      if (key === mine) return "this";
      other = true;
    }
  } catch {
    return "none";
  }
  return other ? "other" : "none";
}

export function webStorage(): Storage | null {
  try {
    return globalThis.localStorage ?? null;
  } catch {
    return null;
  }
}
