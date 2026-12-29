/**
 * 鍵束（`Keyring`）を持ち、呼び出しを受けて処理する側。Web Worker の中で動かす
 * （`keyring.worker.ts`）。Worker を使えない環境（テストの jsdom など）では、画面と同じスレッドで動かす。
 *
 * 鍵は WASM のメモリの中にだけある。外へ返すのは、暗号文、復号した平文、Auth Key（サーバへ送る値）、
 * Vault Key を開けたかどうかだけ。受け取ったパスワード・Secret Key・平文のバイト列は、使い終わったら
 * ゼロで埋める。
 */
import { AccountEncryptionBinding, generate_key_id, KdfFirstStage, KdfUnavailableError, Keyring, WasmLoadError, WebuiPairing, loadWasm } from "./index";
import { fromBase64Url, readJsonAndWipe, toBase64Url } from "../lib/encoding";
import type { AccountEncryptionKey, CreatorRegistry, CreatorRegistryPin } from "../api/client";
import { confirmCreatorRegistry, lostCreatorRevocations } from "./creatorPin";
import { openPublicVault, type PublicVaultRecipient } from "./publicVaultWrap";

export type KeyringRequest = { id: number; op: string; handle?: number; args: unknown[] };

/** Worker が読み込めたことを知らせる応答の `id`（呼び出しの `id` は 1 から振る）。 */
export const READY_ID = 0;

/** 第 2 段のパラメータ（ソルトは 16 バイト）。`null` は v1（第 2 段なし）。 */
export type MasterKdfArgs = { memoryKib: number; iterations: number; parallelism: number; salt: Uint8Array } | null;

/** 鍵導出（Argon2id）の操作。作業領域を確保できなければ `KdfUnavailableError` にする。 */
export const DERIVE_OPS = new Set(["derive", "derive_first_stage", "stage_keyring"]);

/** `serk-core` の `Error::KeyDerivation` の文（作業領域を確保できなかったとき）。 */
const KEY_DERIVATION_FAILED = "鍵導出に失敗しました";

export type KeyringResponse =
  | { id: number; ok: true; value: unknown }
  | { id: number; ok: false; name: string; message: string };

export type ItemCiphertext = { vaultId: string; itemId: string; revision: number; envelope: string };
export type RevisionCiphertext = { revision: number; envelope: string };
/** 暗号化し直す暗号文。`history` なら履歴（`revision` は `revision_number`）。 */
export type ReencryptRequest = { itemId: string; revision: number; history: boolean; envelope: string };

/** 応答の値のうち、コピーせずに渡す（転送する）バッファ。 */
export function transferables(value: unknown): Transferable[] {
  if (value instanceof Uint8Array) return [value.buffer];
  if (Array.isArray(value)) return value.flatMap((v) => (v instanceof Uint8Array ? [v.buffer] : []));
  return [];
}

function wipe(...values: unknown[]): void {
  for (const v of values) if (v instanceof Uint8Array) v.fill(0);
}

export class KeyringHost {
  private keyrings = new Map<number, Keyring>();
  /** WebUI のペアリングの途中の状態（#277。K は JavaScript に返さず、Account Key で封じる）。 */
  private pairings = new Map<number, WebuiPairing>();
  /** 鍵導出の第 1 段の結果（パスワードは持たない。ADR 0012）。ハンドルは鍵束と同じ数の並び。 */
  private stages = new Map<number, KdfFirstStage>();
  private nextHandle = 1;

  async handle(req: KeyringRequest): Promise<KeyringResponse> {
    try {
      return { id: req.id, ok: true, value: await this.run(req) };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      // コストは呼び出し側が `serk-core` の範囲で検査してから渡すので、鍵導出の失敗は作業領域
      // （WASM のメモリ）を確保できなかったことを指す。
      const name =
        err instanceof WasmLoadError
          ? "WasmLoadError"
          : DERIVE_OPS.has(req.op) && message === KEY_DERIVATION_FAILED
            ? "KdfUnavailableError"
            : "KeyringError";
      return {
        id: req.id,
        ok: false,
        name,
        message: name === "KdfUnavailableError" ? new KdfUnavailableError().message : message,
      };
    }
  }

  private keyring(handle: number | undefined): Keyring {
    const keyring = handle === undefined ? undefined : this.keyrings.get(handle);
    if (!keyring) throw new Error("鍵束は破棄済みです");
    return keyring;
  }

  private stage(handle: number | undefined): KdfFirstStage {
    const stage = handle === undefined ? undefined : this.stages.get(handle);
    if (!stage) throw new Error("鍵導出の結果は消去済みです");
    return stage;
  }

  private add(keyring: Keyring): number {
    const h = this.nextHandle++;
    this.keyrings.set(h, keyring);
    return h;
  }

  private pairing(handle: number | undefined): WebuiPairing {
    const pairing = handle === undefined ? undefined : this.pairings.get(handle);
    if (!pairing) throw new Error("ペアリングの状態は破棄済みです");
    return pairing;
  }

  private async run({ op, handle, args }: KeyringRequest): Promise<unknown> {
    switch (op) {
      case "derive_first_stage": {
        const [password, secretKey, memoryKib, iterations, parallelism, salt] = args as [
          Uint8Array,
          Uint8Array,
          number,
          number,
          number,
          Uint8Array,
        ];
        try {
          await loadWasm();
          const stage = KdfFirstStage.derive(password, secretKey, memoryKib, iterations, parallelism, salt);
          const h = this.nextHandle++;
          this.stages.set(h, stage);
          return h;
        } finally {
          wipe(password, secretKey);
        }
      }
      case "stage_take_auth_key":
        return this.stage(handle).take_auth_key();
      case "stage_keyring": {
        // 認証のあとに取った第 2 段のパラメータで鍵束を作る（同じ第 1 段から何度でも作れる）。
        const stage = this.stage(handle);
        const master = args[0] as MasterKdfArgs;
        return this.add(
          master === null
            ? stage.keyring_v1()
            : stage.keyring_v2(master.memoryKib, master.iterations, master.parallelism, master.salt),
        );
      }
      case "stage_free": {
        const stage = handle === undefined ? undefined : this.stages.get(handle);
        if (stage) {
          this.stages.delete(handle!);
          stage.clear();
          stage.free();
        }
        return undefined;
      }
      case "derive": {
        const [password, secretKey, memoryKib, iterations, parallelism, salt] = args as [
          Uint8Array,
          Uint8Array,
          number,
          number,
          number,
          Uint8Array,
        ];
        try {
          await loadWasm();
          return this.add(Keyring.derive(password, secretKey, memoryKib, iterations, parallelism, salt));
        } finally {
          wipe(password, secretKey);
        }
      }
      case "empty": {
        // 鍵を何も持たない鍵束（パスキーの PRF で Account Key だけを開く。ADR 0017 の 4）。
        await loadWasm();
        return this.add(Keyring.empty());
      }
      case "webui_pairing_begin": {
        // ペアリングの状態を作る（#277）。K は作った時点では無く、`respond` のあとも外に出さない。
        await loadWasm();
        const [requestId, origin, accountId, servicePublic, replace] = args as [
          string, string, string, Uint8Array, boolean,
        ];
        const pairing = WebuiPairing.begin(requestId, origin, accountId, servicePublic, replace);
        const h = this.nextHandle++;
        this.pairings.set(h, pairing);
        return h;
      }
      case "webui_pairing_commit":
        return this.pairing(handle).commit();
      case "webui_pairing_respond": {
        // 返事を読んで K を作り、Account Key で封じる。鍵束は呼び出しの引数で渡す。
        const [keyringHandle, replyJson] = args as [number, string];
        const pairing = this.pairing(handle);
        try {
          return pairing.respond(this.keyring(keyringHandle), replyJson);
        } finally {
          // 返事を読んだら状態は使い切っている（成否によらず、秘密はゼロ化して捨てる）。
          this.pairings.delete(handle!);
          pairing.free();
        }
      }
      case "webui_pairing_clear": {
        const pairing = this.pairing(handle);
        pairing.clear();
        this.pairings.delete(handle!);
        pairing.free();
        return undefined;
      }
      case "free": {
        const keyring = handle === undefined ? undefined : this.keyrings.get(handle);
        if (keyring) {
          this.keyrings.delete(handle!);
          keyring.clear();
          keyring.free();
        }
        return undefined;
      }
    }

    const keyring = this.keyring(handle);
    switch (op) {
      case "prepare_local_pairing": {
        const [origin, accountId] = args as [string, string];
        const [code, sealed] = readJsonAndWipe<[string, string]>(this.keyring(handle).prepare_local_pairing(origin, accountId));
        return { code, sealed };
      }
      case "check_local_pairing_envelope": {
        const [origin, accountId, sealed] = args as [string, string, string];
        return this.keyring(handle).check_local_pairing_envelope(origin, accountId, sealed);
      }
      case "resume_local_pairing": {
        const [origin, accountId, sealed] = args as [string, string, string];
        const value = this.keyring(handle).resume_local_pairing(origin, accountId, sealed);
        try {
          return new TextDecoder().decode(value);
        } finally {
          value.fill(0);
        }
      }
      case "verify_local_pairing": {
        const [origin, accountId, sealed, receipt] = args as [string, string, string, string];
        return this.keyring(handle).verify_local_pairing(origin, accountId, sealed, receipt);
      }
      case "verify_local_offer": {
        const [offer, expected, sealed, now] = args as [string, string, string, number];
        return this.keyring(handle).verify_local_offer(offer, expected, sealed, BigInt(now));
      }
      case "seal_local_vault": {
        const [offer, expected, sealed, wrapped, now] = args as [string, string, string, string, number];
        return this.keyring(handle).seal_local_vault(offer, expected, sealed, wrapped, BigInt(now));
      }
      case "seal_local_created_vault": {
        const [offer, expected, sealed, wrapped, key, registry, pin, now] = args as [
          string, string, string, string, AccountEncryptionKey, CreatorRegistry, CreatorRegistryPin, number,
        ];
        return this.keyring(handle).seal_local_created_vault(
          offer, expected, sealed, wrapped, fromBase64Url(key.public_key), key.public_key_mac, key.wrapped_private_key,
          JSON.stringify(registry), JSON.stringify(pin), BigInt(now),
        );
      }
      case "prepare_local_creator_registry": {
        const [offer, scope, pairing, registry, pin, now] = args as [
          string, string, string, string | undefined, string | undefined, number,
        ];
        return this.keyring(handle).prepare_local_creator_registry(offer, scope, pairing, registry, pin, BigInt(now));
      }
      case "seal_local_checkpoint": {
        const [offer, expected, sealed, checkpoint, now] = args as [string, string, string, string, number];
        return this.keyring(handle).seal_local_checkpoint(offer, expected, sealed, checkpoint, BigInt(now));
      }
      case "seal_local_creator_key_states": {
        const [offer, expected, sealed, registry, pin, now] = args as [
          string, string, string, CreatorRegistry, CreatorRegistryPin, number,
        ];
        return this.keyring(handle).seal_local_creator_key_states(
          offer, expected, sealed, JSON.stringify(registry), JSON.stringify(pin), BigInt(now),
        );
      }
      case "seal_local_creator_registration_key_states": {
        const [offer, expected, sealed, setup, registry, pin, now] = args as [
          string, string, string, unknown, CreatorRegistry, CreatorRegistryPin, number,
        ];
        return this.keyring(handle).seal_local_creator_registration_key_states(
          offer, expected, sealed, JSON.stringify(setup), JSON.stringify(registry), JSON.stringify(pin), BigInt(now),
        );
      }
      case "take_auth_key":
        return keyring.take_auth_key();
      case "open_vault": {
        // 前の Vault Key を捨ててから開き直す。開けなければ `false`（その Vault は復号できない）。
        // ローテーション中の新しい鍵は残す（切り替えの応答の確かめに要る。ADR 0013）。
        // 鍵の階層の版 2（Account Key を開いた鍵束）では Account Key で、版 1 では Master Key で開く。
        // Account Key の作り直しのあいだは、Vault ごとの `account_key_id` で、今か保留の Account Key を
        // 選ぶ（ADR 0019 の 5）。どちらの ID でもない Vault は開かない（取りやめた保留の鍵の Vault など）。
        const [vaultId, keyEpoch, wrapped, accountKeyId] = args as [string, number, string, string | null | undefined];
        keyring.close_vault(vaultId);
        try {
          const next = keyring.next_account_key_id();
          const current = keyring.account_key_id();
          if (next !== undefined && accountKeyId === next) {
            keyring.unlock_vault_with_next_account_key(vaultId, BigInt(keyEpoch), wrapped);
          } else if (current !== undefined) {
            if (accountKeyId != null && accountKeyId !== current) return false;
            keyring.unlock_vault_with_account_key(vaultId, BigInt(keyEpoch), wrapped);
          } else {
            keyring.unlock_vault(vaultId, BigInt(keyEpoch), wrapped);
          }
          return true;
        } catch {
          return false;
        }
      }
      case "initialize_next_creator_registry":
        return keyring.initialize_next_creator_registry(args[0] as string, args[1] as string);
      case "create_account_encryption_key": {
        const [accountId, accountKeyId, generation, next] = args as [string, string, number, boolean];
        if (!next && keyring.account_key_id() !== accountKeyId) throw new Error("アカウントの鍵の ID が一致しません");
        const keyId = generate_key_id();
        const binding = new AccountEncryptionBinding(accountId, keyId, BigInt(generation));
        try {
          const record = next ? keyring.create_next_account_encryption_key(binding, accountKeyId) : keyring.create_account_encryption_key(binding);
          try {
            return {
              account_key_id: accountKeyId,
              key_id: keyId,
              generation,
              public_key: toBase64Url(record.public_key),
              wrapped_private_key: record.wrapped_private_key,
              public_key_mac: record.public_key_mac,
            } satisfies AccountEncryptionKey;
          } finally {
            record.free();
          }
        } finally {
          binding.free();
        }
      }
      case "verify_account_encryption_key": {
        const [accountId, key] = args as [string, AccountEncryptionKey];
        if (keyring.account_key_id() !== key.account_key_id) return false;
        const binding = new AccountEncryptionBinding(accountId, key.key_id, BigInt(key.generation));
        try {
          const publicKey = fromBase64Url(key.public_key);
          keyring.verify_account_encryption_public_key(binding, publicKey, key.public_key_mac);
          keyring.verify_account_encryption_keypair(binding, publicKey, key.wrapped_private_key);
          return true;
        } catch {
          return false;
        } finally {
          binding.free();
        }
      }
      case "verify_creator_registry": {
        const [accountId, registry, pin] = args as [string, CreatorRegistry, CreatorRegistryPin];
        try {
          return keyring.verify_creator_registry(accountId, JSON.stringify(registry), JSON.stringify(pin));
        } catch {
          return null;
        }
      }
      case "lost_creator_revocations": {
        const [accountId, copy, registry] = args as [string, CreatorRegistry, CreatorRegistry];
        return lostCreatorRevocations(keyring, accountId, copy, registry);
      }
      case "confirm_creator_registry": {
        const [accountId, registry] = args as [string, CreatorRegistry];
        try {
          return confirmCreatorRegistry(keyring, accountId, registry);
        } catch {
          return null;
        }
      }
      case "open_public_vault": {
        const [vaultId, epoch, wrapped, recipient, registry, pin] = args as [
          string, number, string, PublicVaultRecipient, CreatorRegistry, CreatorRegistryPin,
        ];
        keyring.close_vault(vaultId);
        try {
          return openPublicVault(keyring, vaultId, epoch, wrapped, recipient, registry, pin);
        } catch {
          return null;
        }
      }
      case "close_vault":
        keyring.close_vault(args[0] as string);
        return undefined;
      case "rewrap_vaults": {
        // 開いてある Vault Key を、別の鍵束（第 2 段の切り替えの候補）の Master Key でラップし直す。
        // 候補の Master Key で取り出して元の鍵と一致することを、Rust の側で確かめてある。
        const [target, list] = args as [number, { vaultId: string; keyEpoch: number }[]];
        const candidate = this.keyring(target);
        return list.map(({ vaultId, keyEpoch }) => keyring.rewrap_vault_for(candidate, vaultId, BigInt(keyEpoch)));
      }
      case "adopt_master": {
        // 別の鍵束の Master Key をこの鍵束に移し、移し終えた鍵束は捨てる。
        const source = args[0] as number;
        const from = this.keyring(source);
        keyring.adopt_master(from);
        this.keyrings.delete(source);
        from.free();
        return undefined;
      }
      case "adopt_master_verified": {
        // Master Key を持たない鍵束（PRF で開いた）に、別の鍵束の Master Key を移す。サーバの
        // wrapped_account_key をその Master Key で開いて、鍵束の Account Key と同じときだけ（Rust の側で確かめる）。
        const [source, wrapped] = args as [number, string];
        const from = this.keyring(source);
        keyring.adopt_master_verified(from, wrapped);
        this.keyrings.delete(source);
        from.free();
        return undefined;
      }
      case "forget_vault":
        keyring.forget_vault(args[0] as string);
        return undefined;
      case "create_vault_key": {
        // 版 2 では新しい Vault Key を Account Key で包む（ADR 0017 の 1）。作り直しのあいだは保留の
        // Account Key で包む（サーバは保留の ID だけを受け付ける。ADR 0019 の 3）。包んだ鍵の ID も返し、
        // 呼び出し側は送る `account_key_id` をそれにそろえる。
        const vaultId = args[0] as string;
        const next = keyring.next_account_key_id();
        if (next !== undefined) {
          return { wrapped: keyring.create_vault_key_with_next_account_key(vaultId), accountKeyId: next };
        }
        const current = keyring.account_key_id();
        if (current !== undefined) {
          return { wrapped: keyring.create_vault_key_with_account_key(vaultId), accountKeyId: current };
        }
        return { wrapped: keyring.create_vault_key(vaultId), accountKeyId: null };
      }
      // ---- 版 2 への切り替え（ADR 0017 の 1） ----
      case "create_account_key":
        return keyring.create_account_key();
      case "pending_account_key_id":
        return keyring.pending_account_key_id() ?? null;
      case "wrap_pending_account_key_for":
        // 保留の Account Key を、別の鍵束（切り替えの第 2 段の候補）か自分の Master Key で包む。
        return keyring.wrap_pending_account_key_for(args[0] === null ? keyring : this.keyring(args[0] as number));
      case "rewrap_vaults_with_pending_account_key": {
        // 開いてある Vault Key を保留の Account Key でラップし直す（取り出して一致を Rust の側で確かめる）。
        const list = args[0] as { vaultId: string; keyEpoch: number }[];
        return list.map(({ vaultId, keyEpoch }) =>
          keyring.rewrap_vault_with_pending_account_key(vaultId, BigInt(keyEpoch)),
        );
      }
      case "commit_account_key":
        keyring.commit_account_key(args[0] as string);
        return undefined;
      case "discard_account_key":
        keyring.discard_account_key();
        return undefined;
      // ---- Account Key の作り直し（ADR 0019） ----
      case "next_account_key_id":
        return keyring.next_account_key_id() ?? null;
      case "create_next_account_key":
        return keyring.create_next_account_key();
      case "wrap_next_account_key":
        return keyring.wrap_next_account_key_for(keyring);
      case "unlock_next_account_key": {
        const [accountKeyId, wrapped] = args as [string, string];
        keyring.unlock_next_account_key_with_master(accountKeyId, wrapped);
        return undefined;
      }
      case "commit_next_account_key": {
        const [accountKeyId, wrapped] = args as [string, string];
        keyring.commit_next_account_key(accountKeyId, wrapped);
        return undefined;
      }
      case "discard_next_account_key":
        keyring.discard_next_account_key();
        return undefined;
      case "unlock_account_key": {
        // Master Key で包んだ Account Key を開いて鍵束に入れる（鍵の階層の版 2）。開けなければ例外。
        const [accountKeyId, wrapped] = args as [string, string];
        keyring.unlock_account_key_with_master(accountKeyId, wrapped);
        return undefined;
      }
      case "account_key_id":
        return keyring.account_key_id() ?? null;
      case "unlock_account_key_with_recovery": {
        const [recoveryKey, secretKey, recoveryKeyId, accountKeyId, wrapped] =
          args as [Uint8Array, Uint8Array, string, string, string];
        try {
          keyring.unlock_account_key_with_recovery(recoveryKey, secretKey, recoveryKeyId, accountKeyId, wrapped);
          return undefined;
        } finally {
          wipe(recoveryKey, secretKey);
        }
      }
      case "wrap_account_key_with_recovery": {
        const [recoveryKey, secretKey, recoveryKeyId] = args as [Uint8Array, Uint8Array, string];
        try {
          return keyring.wrap_account_key_with_recovery(recoveryKey, secretKey, recoveryKeyId);
        } finally {
          wipe(recoveryKey, secretKey);
        }
      }
      case "unlock_account_key_with_prf": {
        // PRF の値と Secret Key で、PRF のラップを開いて Account Key を入れる（ADR 0017 の 4・5）。
        // PRF の値と Secret Key は、成功しても失敗しても 0 で埋める。
        const [prf, secretKey, credentialId, accountKeyId, wrapped] = args as [
          Uint8Array,
          Uint8Array,
          Uint8Array,
          string,
          string,
        ];
        try {
          keyring.unlock_account_key_with_prf(prf, secretKey, credentialId, accountKeyId, wrapped);
          return undefined;
        } finally {
          wipe(prf, secretKey);
        }
      }
      case "wrap_account_key_with_prf": {
        // 開いてある Account Key を PRF Wrap Key で包む（開き直して確かめてある。ADR 0017 の 2-1）。
        const [prf, secretKey, credentialId] = args as [Uint8Array, Uint8Array, Uint8Array];
        try {
          return keyring.wrap_account_key_with_prf(prf, secretKey, credentialId);
        } finally {
          wipe(prf, secretKey);
        }
      }
      case "wrap_account_key_for": {
        // 開いてある Account Key を、別の鍵束（第 2 段の切り替えの候補）の Master Key で包む。
        // 包んだものを開き直して元の鍵と一致することを、Rust の側で確かめてある。
        const candidate = this.keyring(args[0] as number);
        return keyring.wrap_account_key_for(candidate);
      }
      case "encrypt_vault_metadata": {
        const [vaultId, json] = args as [string, Uint8Array];
        try {
          return keyring.encrypt_vault_metadata(vaultId, json);
        } finally {
          wipe(json);
        }
      }
      case "decrypt_vault_metadata": {
        const [vaultId, envelope] = args as [string, string];
        return keyring.decrypt_vault_metadata(vaultId, envelope);
      }
      case "encrypt_item": {
        const [vaultId, itemId, revision, json] = args as [string, string, number, Uint8Array];
        try {
          return keyring.encrypt_item(vaultId, itemId, BigInt(revision), json);
        } finally {
          wipe(json);
        }
      }
      case "encrypt_item_revision": {
        const [vaultId, itemId, revision, json] = args as [string, string, number, Uint8Array];
        try {
          return keyring.encrypt_item_revision(vaultId, itemId, BigInt(revision), json);
        } finally {
          wipe(json);
        }
      }
      case "decrypt_items": {
        // まとめて復号する。開けない Vault や壊れた暗号文、版番号の合わない暗号文（巻き戻し）は `null`。
        const list = args[0] as ItemCiphertext[];
        return list.map(({ vaultId, itemId, revision, envelope }) => {
          try {
            return keyring.decrypt_item(vaultId, itemId, BigInt(revision), envelope);
          } catch {
            return null;
          }
        });
      }
      case "begin_rotation": {
        const [handle, vaultId, keyEpoch] = args as [string, string, number];
        const wrapped = keyring.begin_rotation(handle, vaultId, BigInt(keyEpoch));
        return { wrapped, accountKeyId: keyring.rotation_account_key_id(handle) ?? null };
      }
      case "resume_rotation": {
        const [handle, vaultId, keyEpoch, wrapped] = args as [string, string, number, string];
        keyring.resume_rotation(handle, vaultId, BigInt(keyEpoch), wrapped);
        return undefined;
      }
      case "forget_rotation":
        keyring.forget_rotation(args[0] as string);
        return undefined;
      case "rotation_matches": {
        const [handle, vaultId, keyEpoch, wrapped] = args as [string, string, number, string];
        return keyring.rotation_matches(handle, vaultId, BigInt(keyEpoch), wrapped);
      }
      case "reencrypt_vault_metadata": {
        const [handle, envelope] = args as [string, string];
        return keyring.reencrypt_vault_metadata(handle, envelope);
      }
      case "reencrypt_items": {
        // 今の鍵で復号して新しい鍵で暗号化し直す。平文は Worker の外に出さない。
        const [handle, list] = args as [string, ReencryptRequest[]];
        return list.map(({ itemId, revision, history, envelope }) =>
          history
            ? keyring.reencrypt_item_revision(handle, itemId, BigInt(revision), envelope)
            : keyring.reencrypt_item(handle, itemId, BigInt(revision), envelope),
        );
      }
      case "decrypt_item_revisions": {
        const [vaultId, itemId, list] = args as [string, string, RevisionCiphertext[]];
        return list.map(({ revision, envelope }) => {
          try {
            return keyring.decrypt_item_revision(vaultId, itemId, BigInt(revision), envelope);
          } catch {
            return null;
          }
        });
      }
      default:
        throw new Error(`未知の操作です（${op}）`);
    }
  }
}
