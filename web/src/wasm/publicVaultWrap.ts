import type { AccountEncryptionKey, AccountEncryptionState, CreatorRegistry, CreatorRegistryPin, ServerVault } from "../api/client";
import { fromBase64Url } from "../lib/encoding";
import { AccountEncryptionBinding, type Keyring } from "./index";

export type PublicVaultRecipient = {
  accountId: string;
  key: AccountEncryptionKey;
};

export function isSymmetricVaultWrap(vault: ServerVault): boolean {
  return (vault.key_wrap_kind === undefined || vault.key_wrap_kind === "symmetric")
    && vault.recipient_key_id === undefined && vault.recipient_key_generation === undefined;
}

/** 開いた公開鍵ラップを同期時に照合するための値。対称ラップでは控えない。 */
export function publicVaultWrapMarker(vault: ServerVault): string | null {
  return isSymmetricVaultWrap(vault) ? null : JSON.stringify([
    vault.generation, vault.key_wrap_kind, vault.account_key_id, vault.recipient_key_id,
    vault.recipient_key_generation, vault.wrapped_key,
  ]);
}

export function publicVaultRecipient(
  vault: ServerVault,
  accountId: string | null | undefined,
  state: AccountEncryptionState | null | undefined,
): PublicVaultRecipient | null {
  if (!accountId || state?.account_id !== accountId || state.key === null || vault.key_wrap_kind !== "hpke") return null;
  const key = state.key;
  if (key.account_key_id !== vault.account_key_id || key.key_id !== vault.recipient_key_id
      || key.generation !== vault.recipient_key_generation || key.generation !== state.last_generation) return null;
  return { accountId, key };
}

/** 秘密鍵の封印を開く前に WASM が受取先の MAC を照合する。秘密鍵は Worker 内の WASM メモリで破棄する。 */
export function openPublicVault(
  keyring: Keyring,
  vaultId: string,
  keyEpoch: number,
  wrapped: string,
  recipient: PublicVaultRecipient,
  registry: CreatorRegistry,
  pin: CreatorRegistryPin,
): string | null {
  const { key, accountId } = recipient;
  if (keyring.account_key_id() !== key.account_key_id) return null;
  const binding = new AccountEncryptionBinding(accountId, key.key_id, BigInt(key.generation));
  try {
    return keyring.unlock_vault_with_account_encryption_key(
      binding, vaultId, BigInt(keyEpoch), fromBase64Url(key.public_key), key.public_key_mac,
      key.wrapped_private_key, wrapped, JSON.stringify(registry), JSON.stringify(pin),
    );
  } finally {
    binding.free();
  }
}
