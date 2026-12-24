/**
 * この端末に保存したアカウント（メールアドレスと Secret Key、#167、ADR 0003 の 2-2）。
 *
 * - 利用者がログインのときに「この端末に保存」を選んだときだけ置く。消すのは設定の画面の明示の操作だけで、
 *   ログアウトでは消さない
 * - 置き場所は localStorage の `serk.deviceAccount`。形は Chrome 拡張の `StoredAccount`
 *   （`extension/src/core/storage.ts`）にそろえ、`{ v, serverUrl, email, secretKey }`（Secret Key は
 *   16 バイトを数の配列で）にする。WebUI は配信元と同じ origin のサーバにつなぐので、localStorage は
 *   サーバの公開 URL ごとに分かれる。`serverUrl` に保存したときの origin を入れ、今の origin と違えば読まない
 * - マスターパスワード・Master Key・Vault Key・復号した平文は置かない（`vault/session.ts` の冒頭）
 */
import { useSyncExternalStore } from "react";
import { formatSecretKey, parseSecretKey } from "./secretKey";

const STORAGE_KEY = "serk.deviceAccount";

type Stored = {
  v: 1;
  /** 保存したときの origin（サーバの公開 URL）。 */
  serverUrl: string;
  email: string;
  /** Secret Key（16 バイトを数の配列で）。 */
  secretKey: number[];
};

/** 画面に渡す形。Secret Key は含めない（使う直前に `savedSecretKey` で読む）。 */
export type DeviceAccount = { email: string };

function storage(): Storage | null {
  try {
    return globalThis.localStorage ?? null;
  } catch {
    return null;
  }
}

function currentOrigin(): string {
  return globalThis.location?.origin ?? "";
}

function isByteArray(value: unknown, length: number): value is number[] {
  return Array.isArray(value) && value.length === length && value.every((b) => Number.isInteger(b) && b >= 0 && b <= 255);
}

/** 読んだ値の形を確かめる。違えば `null`（壊れた値・ほかの origin の値は使わない）。 */
function parse(raw: string | null): Stored | null {
  if (!raw) return null;
  try {
    const value = JSON.parse(raw) as Record<string, unknown> | null;
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    if (value.v !== 1 || value.serverUrl !== currentOrigin()) return null;
    if (typeof value.email !== "string" || value.email === "") return null;
    if (!isByteArray(value.secretKey, 16)) return null;
    return value as unknown as Stored;
  } catch {
    return null;
  }
}

function readRaw(): string | null {
  try {
    return storage()?.getItem(STORAGE_KEY) ?? null;
  } catch {
    return null;
  }
}

/** 前に返した値。同じメールアドレスなら同じオブジェクトを返す（Secret Key を含む値はモジュールに残さない）。 */
let cached: DeviceAccount | null = null;

const LOCK_NAME = "serk.deviceAccount";

/**
 * 保存の照合から書き込みまでを、同じ origin のタブのあいだで 1 つずつ行う（Web Locks API）。
 * ほかのタブが照合と書き込みのあいだに保存し直して、確かめていないアカウントを消さないため。
 * Web Locks API が無い環境（古いブラウザ・テスト）では、そのまま行う。ロックを取れなければ `onError`。
 */
async function exclusive<T>(fn: () => T, onError: T): Promise<T> {
  const locks = (globalThis.navigator as Navigator | undefined)?.locks;
  try {
    if (!locks) return fn();
    return await locks.request(LOCK_NAME, () => fn());
  } catch {
    return onError;
  }
}
const listeners = new Set<() => void>();

/** 保存したアカウント（Secret Key を除く）。無ければ `null`。 */
export function getDeviceAccount(): DeviceAccount | null {
  const stored = parse(readRaw());
  const email = stored?.email ?? null;
  if (stored) stored.secretKey.fill(0);
  if (email !== (cached?.email ?? null)) cached = email === null ? null : { email };
  return cached;
}

/** メールアドレスが保存したアカウントと同じか（大文字と小文字を区別しない）。 */
export function isDeviceAccount(account: DeviceAccount | null, email: string): boolean {
  return account !== null && account.email.toLowerCase() === email.trim().toLowerCase();
}

/**
 * 保存した Secret Key を、ログインとロックの解除に渡す表記で返す。`email` のアカウントのものが無ければ `null`。
 * 呼ぶ前に `loadWasm()` で WASM を読み込んでおくこと。
 */
export function savedSecretKey(email: string): string | null {
  const stored = parse(readRaw());
  if (!stored || stored.email.toLowerCase() !== email.trim().toLowerCase()) return null;
  const bytes = Uint8Array.from(stored.secretKey);
  stored.secretKey.fill(0);
  try {
    return formatSecretKey(bytes);
  } finally {
    bytes.fill(0);
  }
}

/**
 * メールアドレスと Secret Key をこの端末に保存する。
 *
 * `expected` を渡すと、書く直前に今の保存を読み直し、保存しているアカウント（無ければ `null`）が
 * `expected` と違えば（利用者が確かめたあとにほかのタブで保存し直したなど）書かずに `changed` を返す。
 * 同じアカウントを保存し直すのは構わない。保存できなければ（プライベートブラウズなど）`failed`。
 * 呼ぶ前に `loadWasm()` で WASM を読み込んでおくこと。
 */
export function saveDeviceAccount(
  email: string,
  secretKeyText: string,
  expected?: string | null,
): Promise<"saved" | "changed" | "failed"> {
  return exclusive(() => saveNow(email, secretKeyText, expected), "failed");
}

function saveNow(email: string, secretKeyText: string, expected?: string | null): "saved" | "changed" | "failed" {
  const bytes = parseSecretKey(secretKeyText);
  if (!bytes) return "failed";
  const stored: Stored = { v: 1, serverUrl: currentOrigin(), email: email.trim(), secretKey: Array.from(bytes) };
  bytes.fill(0);
  try {
    const s = storage();
    if (!s) return "failed";
    if (expected !== undefined) {
      const current = parse(s.getItem(STORAGE_KEY));
      const currentEmail = current?.email.toLowerCase() ?? null;
      if (current) current.secretKey.fill(0);
      const ok =
        currentEmail === null
          ? expected === null
          : currentEmail === stored.email.toLowerCase() || currentEmail === expected?.trim().toLowerCase();
      if (!ok) return "changed";
    }
    s.setItem(STORAGE_KEY, JSON.stringify(stored));
    return "saved";
  } catch {
    return "failed";
  } finally {
    stored.secretKey.fill(0);
    notify();
  }
}

/**
 * この端末の保存を消す。保存しているのが `email` のアカウントでなければ（確認のあいだにほかのタブで
 * 保存し直したなど）消さずに `changed`、消せなければ（localStorage を読み書きできないなど）`failed`。
 */
export function forgetDeviceAccount(email: string): Promise<"removed" | "changed" | "failed"> {
  return exclusive(() => forgetNow(email), "failed");
}

/**
 * `still()` が真のときだけ、この端末の保存を消す（`forgetDeviceAccount` と同じ）。`still()` はロックを取ったあとに
 * 呼ぶので、照らしてから消すまでのあいだに、ほかのタブが保存し直すことは無い。偽なら消さずに `skipped`。
 */
export function forgetDeviceAccountIf(
  email: string,
  still: () => boolean,
): Promise<"removed" | "changed" | "skipped" | "failed"> {
  return exclusive(() => {
    let ok: boolean;
    try {
      ok = still();
    } catch {
      return "failed" as const;
    }
    return ok ? forgetNow(email) : ("skipped" as const);
  }, "failed");
}

function forgetNow(email: string): "removed" | "changed" | "failed" {
  try {
    const s = storage();
    if (!s) return "failed";
    // 読み取りの失敗（例外）は `failed`。読めて違うアカウントなら、ほかのタブで保存が変わった。
    const stored = parse(s.getItem(STORAGE_KEY));
    const same = stored !== null && stored.email.toLowerCase() === email.trim().toLowerCase();
    if (stored) stored.secretKey.fill(0);
    if (!same) return "changed";
    s.removeItem(STORAGE_KEY);
    return s.getItem(STORAGE_KEY) === null ? "removed" : "failed";
  } catch {
    return "failed";
  } finally {
    notify();
  }
}

/**
 * メールアドレスを変えたので、保存したアカウントのメールアドレスを書き換える（ADR 0016 の 3）。
 * 保存しているのが `oldEmail` のアカウントでなければ何もしない。Secret Key は変えない。
 */
export function renameDeviceAccount(oldEmail: string, newEmail: string): Promise<"renamed" | "unchanged" | "failed"> {
  return exclusive(() => renameNow(oldEmail, newEmail), "failed");
}

function renameNow(oldEmail: string, newEmail: string): "renamed" | "unchanged" | "failed" {
  let stored: Stored | null = null;
  try {
    const s = storage();
    if (!s) return "unchanged";
    stored = parse(s.getItem(STORAGE_KEY));
    if (!stored || stored.email.toLowerCase() !== oldEmail.trim().toLowerCase()) return "unchanged";
    stored.email = newEmail.trim();
    s.setItem(STORAGE_KEY, JSON.stringify(stored));
    return "renamed";
  } catch {
    return "failed";
  } finally {
    stored?.secretKey.fill(0);
    notify();
  }
}

/** 確認のダイアログの文。 */
export function forgetPrompt(email: string): string {
  return `${email} の Secret Key をこのデバイスから削除しますか？`;
}

/** `forgetDeviceAccount` が消さなかったときに出す文。 */
export const FORGET_FAILED = "このデバイスから削除できませんでした。";

function notify(): void {
  for (const l of listeners) l();
}

/** ほかのタブで保存・削除したら（`storage` イベント）知らせる。 */
function onStorage(event: StorageEvent): void {
  if (event.key !== STORAGE_KEY && event.key !== null) return;
  notify();
}

function subscribe(listener: () => void): () => void {
  if (listeners.size === 0) globalThis.addEventListener?.("storage", onStorage);
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0) globalThis.removeEventListener?.("storage", onStorage);
  };
}

export function useDeviceAccount(): DeviceAccount | null {
  return useSyncExternalStore(subscribe, getDeviceAccount);
}
