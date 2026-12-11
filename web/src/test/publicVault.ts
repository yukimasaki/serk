import { ApiClient, type AccountEncryptionState, type ServerVault } from "../api/client";
import { fromBase64Url, toBase64Url, utf8 } from "../lib/encoding";
import { AccountEncryptionBinding, KdfFirstStage, generate_key_id, parse_secret_key } from "../wasm/pkg/serk_wasm.js";
import type { FakeServer } from "./fakeServer";

/** 版 2 の Vault の鍵を保ったまま、テストサーバへ公開鍵ラップを置く。 */
export async function addPublicVaultWrap(
  server: FakeServer, baseUrl: string, email: string, password: string, secretKey: string, vaultId: string,
): Promise<AccountEncryptionState> {
  const api = new ApiClient({ baseUrl, credentials: "omit" });
  const params = await api.kdfParams(email);
  const pw = utf8(password);
  const sk = parse_secret_key(secretKey)!;
  const stage = KdfFirstStage.derive(pw, sk, params.memory_kib, params.iterations, params.parallelism, fromBase64Url(params.salt));
  pw.fill(0);
  sk.fill(0);
  try {
    const authKey = stage.take_auth_key();
    try {
      const login = await api.login(email, toBase64Url(authKey), "test public wrap");
      if (login.kind !== "signedIn") throw new Error("login failed");
    } finally {
      authKey.fill(0);
    }
    const info = (await api.account())!;
    const { master_kdf, wrapped_account_key, account_key_id } = await api.masterKdf();
    if (!master_kdf || !wrapped_account_key || !account_key_id) throw new Error("account key missing");
    const ring = stage.keyring_v2(master_kdf.memory_kib, master_kdf.iterations, master_kdf.parallelism, fromBase64Url(master_kdf.salt));
    const keyId = generate_key_id();
    const binding = new AccountEncryptionBinding(info.account_id, keyId, 1n);
    try {
      const vault = server.vaults.get(vaultId)!;
      ring.unlock_account_key_with_master(account_key_id, wrapped_account_key);
      ring.unlock_vault_with_account_key(vault.id, BigInt(vault.key_epoch), vault.wrapped_key);
      const record = ring.create_account_encryption_key(binding);
      try {
        const state: AccountEncryptionState = {
          account_id: info.account_id,
          last_generation: 1,
          key: {
            account_key_id,
            key_id: keyId,
            generation: 1,
            public_key: toBase64Url(record.public_key),
            wrapped_private_key: record.wrapped_private_key,
            public_key_mac: record.public_key_mac,
          },
        };
        const patch: Partial<ServerVault> = {
          key_wrap_kind: "hpke",
          recipient_key_id: keyId,
          recipient_key_generation: 1,
          wrapped_key: ring.wrap_vault_key_for_account(binding, vault.id, BigInt(vault.key_epoch), record.public_key, record.public_key_mac),
        };
        Object.assign(vault, patch);
        server.accountEncryption.set(email, state);
        return state;
      } finally {
        record.free();
      }
    } finally {
      binding.free();
      ring.clear();
      ring.free();
    }
  } finally {
    stage.clear();
    stage.free();
    if (api.signedIn) await api.logout();
  }
}
