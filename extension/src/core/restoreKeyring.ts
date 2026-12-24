/**
 * 拡張の鍵束（WASM の `Keyring` を直接持つ）を、WebUI と共有する処理（`@web/vault/serverRestore`）に渡す形にする。
 */
import type { ServerVault } from "@web/api/client";
import type { RevisionsRecord } from "@web/vault/knownRevisions";
import type { RestoreKeyring } from "@web/vault/serverRestore";
import type { Keyring } from "@web/wasm";
import { confirmCreatorRegistry, lostCreatorRevocations } from "@web/wasm/creatorPin";
import { openPublicVault } from "@web/wasm/publicVaultWrap";

/**
 * 対称ラップの Vault Key を開く（版 2 では Account Key で）。Account Key の作り直しのあいだは、Vault ごとの
 * `account_key_id` で今か保留の Account Key を選ぶ（ADR 0019 の 8）。どちらの ID でもない Vault は開かない。
 */
export function openSymmetricVault(
  keyring: Keyring,
  v: Pick<ServerVault, "id" | "key_epoch" | "wrapped_key" | "account_key_id">,
): boolean {
  try {
    const next = keyring.next_account_key_id();
    const current = keyring.account_key_id();
    if (next !== undefined && v.account_key_id === next) {
      keyring.unlock_vault_with_next_account_key(v.id, BigInt(v.key_epoch), v.wrapped_key);
    } else if (current !== undefined) {
      if (v.account_key_id != null && v.account_key_id !== current) return false;
      keyring.unlock_vault_with_account_key(v.id, BigInt(v.key_epoch), v.wrapped_key);
    } else {
      keyring.unlock_vault(v.id, BigInt(v.key_epoch), v.wrapped_key);
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * 復元の確認で使う操作。アイテムは、控え（版か、削除の記録）のあるものだけを復号する。控えの無いものは下げるものが
 * 無く、拡張に出していない Vault の中身を平文にしないため（ADR 0014 の 2）。
 */
export function restoreKeyring(keyring: Keyring, revisions: RevisionsRecord): RestoreKeyring {
  const attempt = <T>(fn: () => T): T | null => {
    try {
      return fn();
    } catch {
      return null;
    }
  };
  return {
    openVault: async (id, key_epoch, wrapped_key, account_key_id = null) =>
      openSymmetricVault(keyring, { id, key_epoch, wrapped_key, account_key_id }),
    openPublicVault: async (id, epoch, wrapped, recipient, registry, pin) =>
      attempt(() => openPublicVault(keyring, id, epoch, wrapped, recipient, registry, pin)),
    confirmCreatorRegistry: async (accountId, registry) => attempt(() => confirmCreatorRegistry(keyring, accountId, registry)),
    lostCreatorRevocations: async (accountId, copy, registry) => lostCreatorRevocations(keyring, accountId, copy, registry),
    decryptItems: async (list) =>
      list.map(({ vaultId, itemId, revision, envelope }) => {
        const key = `${vaultId}/${itemId}`;
        if (!revisions.items.has(key) && !revisions.removedItems.has(key)) return null;
        return attempt(() => keyring.decrypt_item(vaultId, itemId, BigInt(revision), envelope));
      }),
  };
}
