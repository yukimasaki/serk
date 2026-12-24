import { generateKeyPairSync, sign } from "node:crypto";
import { ApiClient, type AccountEncryptionState, type CreatorRegistry, type CreatorRegistryPin, type ServerVault } from "../api/client";
import { fromBase64Url, toBase64Url, utf8 } from "../lib/encoding";
import { AccountEncryptionBinding, KdfFirstStage, generate_key_id, parse_secret_key } from "../wasm/pkg/serk_wasm.js";
import { saveBrowserCreatorPin } from "../wasm/creatorPin";
import type { FakeServer } from "./fakeServer";

const checkpoints = new Map<string, CreatorRegistryPin>();

/** `addPublicVaultWrap` の `revocations` に入れた一覧の確認値。 */
export const checkpointOf = (registry: CreatorRegistry): CreatorRegistryPin => checkpoints.get(registry.mac)!;

/**
 * 版 2 の Vault の鍵を保ったまま、テストサーバへ公開鍵ラップを置く。
 *
 * `revocations` には、そのあとの一覧を順に足す：署名鍵を失効させた版 2、失効が消えて別の署名鍵が登録された版 3、
 * 失効したまま別の署名鍵が登録された版 3、版 3 で消えた失効を戻した版 4、失効した署名鍵が一覧から消えた版 3。
 * 版の番号は、最初の一覧を版 1 としたもの。`first` は最初の一覧の版。
 */
export async function addPublicVaultWrap(
  server: FakeServer, baseUrl: string, email: string, password: string, secretKey: string, vaultId: string,
  revocations?: CreatorRegistry[], first = 1,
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
        const signerId = generate_key_id();
        const { privateKey, publicKey } = generateKeyPairSync("ed25519");
        const pub = publicKey.export({ format: "jwk" }).x!;
        const draft: CreatorRegistry = {
          account_id: info.account_id, account_key_id, version: first, mac: "",
          signers: [{ signer_id: signerId, service_id: generate_key_id(), public_key: pub, revoked: false }],
        };
        const [registry, pin] = JSON.parse(ring.authenticate_creator_registry(JSON.stringify(draft))) as [CreatorRegistry, CreatorRegistryPin];
        if (revocations) {
          const signer = draft.signers[0]!;
          const revoked = { ...signer, revoked: true };
          const other = {
            ...signer, signer_id: generate_key_id(), public_key: generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" }).x!,
          };
          for (const [version, signers] of [[2, [revoked]], [3, [signer, other]], [3, [revoked, other]], [4, [revoked, other]], [3, [other]]] as const) {
            const next = { ...draft, version: version + first - 1, signers: [...signers].sort((a, b) => (a.signer_id < b.signer_id ? -1 : 1)) };
            const [updated, checkpoint] = JSON.parse(ring.authenticate_creator_registry(JSON.stringify(next))) as [CreatorRegistry, CreatorRegistryPin];
            checkpoints.set(updated.mac, checkpoint);
            revocations.push(updated);
          }
        }
        const hpke = ring.wrap_vault_key_for_account(binding, vault.id, BigInt(vault.key_epoch), record.public_key, record.public_key_mac);
        const prefix = "v1:creator-signed:ed25519:";
        const num = (value: number) => {
          const bytes = Buffer.alloc(8);
          bytes.writeBigUInt64BE(BigInt(value));
          return bytes;
        };
        const message = Buffer.concat([
          prefix, info.account_id, account_key_id, vault.id, num(vault.key_epoch), keyId, num(1), signerId, hpke,
        ].flatMap((part) => {
          const bytes = Buffer.from(part);
          return [num(bytes.length), bytes];
        }));
        const signature = sign(null, message, privateKey).toString("base64url");
        server.creatorRegistries.set(email, registry);
        server.creatorCheckpoints.set(email, pin);
        if (typeof localStorage !== "undefined") saveBrowserCreatorPin(pin);
        const patch: Partial<ServerVault> = {
          key_wrap_kind: "hpke",
          recipient_key_id: keyId,
          recipient_key_generation: 1,
          wrapped_key: `${prefix}${signerId}:${signature}:${hpke}`,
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
