import type { CreatorRegistryPin } from "../api/client";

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

export function browserCreatorPin(accountId: string, accountKeyId: string): CreatorRegistryPin | null {
  try {
    const prefix = creatorPinPrefix(accountId, accountKeyId);
    const records: [string, unknown][] = [];
    for (let i = 0; i < localStorage.length; i += 1) {
      const key = localStorage.key(i);
      if (key?.startsWith(prefix)) records.push([key, localStorage.getItem(key)]);
    }
    return latestCreatorPin(records, accountId, accountKeyId);
  } catch {
    return null;
  }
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
