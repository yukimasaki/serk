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

/** 前に失効させた署名鍵が、サーバの一覧で有効に戻っているか消えている（#401）。 */
export const LOST_REVOCATIONS =
  "失効した署名鍵が、サーバで有効に戻っています。CLI で serk account restore-vault-creators を実行してください。";

/**
 * 最後に確かめた一覧の写しの置き場。確認値（版とダイジェスト）だけでは、版が新しい一覧から失効が消えたことに
 * 気づけない（#401）。公開鍵・ID・MAC だけで、秘密の値は無い。WebUI は localStorage、拡張は chrome.storage.local。
 */
export function creatorRegistryKey(accountId: string, accountKeyId: string): string {
  return `serk/creator-registry/${accountId}/${accountKeyId}`;
}

/** 写しを読む。形が違うか、別の鍵のものなら `null`（写しが無いのと同じ扱いにする）。 */
export function parseCreatorRegistry(json: unknown, accountId: string, accountKeyId: string): CreatorRegistry | null {
  if (typeof json !== "string") return null;
  try {
    const copy = JSON.parse(json) as CreatorRegistry | null;
    return copy !== null && copy.account_id === accountId && copy.account_key_id === accountKeyId
      && Number.isSafeInteger(copy.version) && Array.isArray(copy.signers) ? copy : null;
  } catch {
    return null;
  }
}

/** `copy` で失効しているのに `registry` で失効になっていない署名鍵の ID。 */
export function lostCreatorRevocations(
  keyring: Keyring, accountId: string, copy: CreatorRegistry, registry: CreatorRegistry,
): string[] {
  return keyring.lost_creator_revocations(accountId, JSON.stringify(copy), JSON.stringify(registry));
}

/** `ids` の署名鍵のうち、`registry` で失効になっていないもの。 */
export function stillValid(ids: string[], registry: CreatorRegistry | null): string[] {
  return ids.filter((id) => !registry?.signers.some((s) => s.signer_id === id && s.revoked));
}

export function browserCreatorRegistry(accountId: string, accountKeyId: string): CreatorRegistry | null {
  try {
    return parseCreatorRegistry(localStorage.getItem(creatorRegistryKey(accountId, accountKeyId)), accountId, accountKeyId);
  } catch {
    return null;
  }
}

/**
 * MAC を確かめ、確認値を進めた一覧の写しを残す。ほかのタブが確認値を先へ進めていれば替えない。前の写しの版とは
 * 比べない（大きい版に書き換えられると、写しが古いまま残るため）。残せなくても、呼び出し側は止めない。
 */
export function saveBrowserCreatorRegistry(registry: CreatorRegistry): void {
  const { account_id, account_key_id, version } = registry;
  if (browserCreatorPin(account_id, account_key_id)?.version !== version) return;
  try {
    localStorage.setItem(creatorRegistryKey(account_id, account_key_id), JSON.stringify(registry));
  } catch {
    // 写しが無くても、版とダイジェストは確認値で比べる。
  }
}

/** サーバの復元の確認で、写しを確かめた一覧に替える。前の写しに書き戻す関数を返す。書けなければ例外。 */
export function resetBrowserCreatorRegistry(registry: CreatorRegistry): () => void {
  return replaceItem(creatorRegistryKey(registry.account_id, registry.account_key_id), JSON.stringify(registry));
}

/** 値を替える（`null` なら消す）。前の値に書き戻す関数を返す。 */
function replaceItem(key: string, value: string | null): () => void {
  const put = (v: string | null) => (v === null ? localStorage.removeItem(key) : localStorage.setItem(key, v));
  const before = localStorage.getItem(key);
  put(value);
  return () => put(before);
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

/**
 * この Account Key の確認値と写しを消す。前の値に書き戻す関数を返す。写しだけが残ると、版 1 から作り直した一覧を
 * 「失効が消えた」と断り、確認値が無いので復元の確認でも抜けられない。途中で止まっても残らないように、先に消す。
 */
export function clearBrowserCreatorTrust(accountId: string, accountKeyId: string): () => void {
  const undoPins = undoBrowserPins(accountId, accountKeyId);
  const undoCopy = replaceItem(creatorRegistryKey(accountId, accountKeyId), null);
  for (const key of browserPinKeys(accountId, accountKeyId)) localStorage.removeItem(key);
  return () => {
    undoPins();
    undoCopy();
  };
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
