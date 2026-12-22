import type { CreatorRegistry, CreatorRegistryPin } from "../api/client";
import type { Keyring } from "./index";

export function creatorPinPrefix(accountId: string, accountKeyId: string): string {
  return `serk/creator-pin/${accountId}/${accountKeyId}/`;
}

export function creatorPinStorageKey(pin: CreatorRegistryPin): string {
  return `${creatorPinPrefix(pin.account_id, pin.account_key_id)}${pin.version}/${pin.digest}`;
}

export function parseCreatorPin(json: string | null | undefined): CreatorRegistryPin | null {
  if (!json) return null;
  try {
    const pin = JSON.parse(json) as CreatorRegistryPin | null;
    if (pin === null || typeof pin.account_id !== "string" || typeof pin.account_key_id !== "string"
      || !/^[A-Za-z0-9_-]{1,128}$/.test(pin.account_id) || !/^[0-9a-f]{32}$/.test(pin.account_key_id)
      || typeof pin.digest !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(pin.digest)
      || !Number.isSafeInteger(pin.version) || pin.version < 1) return null;
    return pin;
  } catch {
    return null;
  }
}

export function sameCreatorPin(a: CreatorRegistryPin | null, b: CreatorRegistryPin | null): boolean {
  return a !== null && b !== null && a.account_id === b.account_id && a.account_key_id === b.account_key_id
    && a.version === b.version && a.digest === b.digest;
}

export function latestCreatorPin(
  records: Iterable<[string, unknown]>, accountId: string, accountKeyId: string,
): CreatorRegistryPin | null {
  const prefix = creatorPinPrefix(accountId, accountKeyId);
  let latest: CreatorRegistryPin | null = null;
  let conflict = false;
  for (const [key, value] of records) {
    if (!key.startsWith(prefix) || typeof value !== "string") continue;
    const pin = parseCreatorPin(value);
    if (pin === null || key !== creatorPinStorageKey(pin)) continue;
    if (!latest || pin.version > latest.version) {
      latest = pin;
      conflict = false;
    } else if (pin.version === latest.version && !sameCreatorPin(latest, pin)) {
      conflict = true;
    }
  }
  return conflict ? null : latest;
}

/**
 * 確認済みの版と比べずに MAC だけを確かめ、一覧の確認値を返す（サーバの復元の確認。ADR 0019 の 7-1）。合わなければ
 * 例外。確認値は MAC を付け直した写しから作り、照らすのは渡された一覧の MAC。写しの MAC は外に出さない。
 */
export function confirmCreatorRegistry(keyring: Keyring, accountId: string, registry: CreatorRegistry): string {
  const json = JSON.stringify(registry);
  const [, pin] = JSON.parse(keyring.authenticate_creator_registry(json)) as [CreatorRegistry, CreatorRegistryPin];
  return keyring.verify_creator_registry(accountId, json, JSON.stringify(pin));
}

/** この Account Key の確認値の、localStorage の鍵（版ごと）。 */
function browserPinKeys(accountId: string, accountKeyId: string): string[] {
  const prefix = creatorPinPrefix(accountId, accountKeyId);
  const keys: string[] = [];
  for (let i = 0; i < localStorage.length; i += 1) {
    const key = localStorage.key(i);
    if (key?.startsWith(prefix)) keys.push(key);
  }
  return keys;
}

export function browserCreatorPin(accountId: string, accountKeyId: string): CreatorRegistryPin | null {
  try {
    const records = browserPinKeys(accountId, accountKeyId).map((key): [string, unknown] => [key, localStorage.getItem(key)]);
    return latestCreatorPin(records, accountId, accountKeyId);
  } catch {
    return null;
  }
}

/**
 * サーバの復元の確認（ADR 0019 の 7-1）で、確認値を MAC を確かめた一覧のものに替える。読むときは版の大きい
 * ものを使うので、ほかの版を消す。先に書き、書けなければ何も消さずに例外にする。前の確認値に書き戻す関数を返す。
 */
export function resetBrowserCreatorPin(pin: CreatorRegistryPin): () => void {
  const undo = undoBrowserPins(pin.account_id, pin.account_key_id);
  const kept = creatorPinStorageKey(pin);
  localStorage.setItem(kept, JSON.stringify(pin));
  for (const key of browserPinKeys(pin.account_id, pin.account_key_id)) if (key !== kept) localStorage.removeItem(key);
  return undo;
}

/** この Account Key の確認値を消す。前の確認値に書き戻す関数を返す。 */
export function clearBrowserCreatorPins(accountId: string, accountKeyId: string): () => void {
  const undo = undoBrowserPins(accountId, accountKeyId);
  for (const key of browserPinKeys(accountId, accountKeyId)) localStorage.removeItem(key);
  return undo;
}

/** 今の確認値を控え、そこに書き戻す関数を返す。先に書いてから、あとで足されたものを消す。 */
function undoBrowserPins(accountId: string, accountKeyId: string): () => void {
  const before = new Map(browserPinKeys(accountId, accountKeyId).map((key) => [key, localStorage.getItem(key)!]));
  return () => {
    for (const [key, value] of before) localStorage.setItem(key, value);
    for (const key of browserPinKeys(accountId, accountKeyId)) if (!before.has(key)) localStorage.removeItem(key);
  };
}

/** 版は追記する。別タブの保存で古い版に戻さない。 */
export function saveBrowserCreatorPin(pin: CreatorRegistryPin): boolean {
  try {
    localStorage.setItem(creatorPinStorageKey(pin), JSON.stringify(pin));
    return sameCreatorPin(browserCreatorPin(pin.account_id, pin.account_key_id), pin);
  } catch {
    return false;
  }
}
