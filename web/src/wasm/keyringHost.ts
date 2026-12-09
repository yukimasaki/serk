/**
 * 鍵束（`Keyring`）を持ち、呼び出しを受けて処理する側。Web Worker の中で動かす
 * （`keyring.worker.ts`）。Worker を使えない環境（テストの jsdom など）では、画面と同じスレッドで動かす。
 *
 * 鍵は WASM のメモリの中にだけある。外へ返すのは、暗号文、復号した平文、Auth Key（サーバへ送る値）、
 * Vault Key を開けたかどうかだけ。受け取ったパスワード・Secret Key・平文のバイト列は、使い終わったら
 * ゼロで埋める。
 */
import { Keyring, WasmLoadError, loadWasm } from "./index";

export type KeyringRequest = { id: number; op: string; handle?: number; args: unknown[] };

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
  private nextHandle = 1;

  async handle(req: KeyringRequest): Promise<KeyringResponse> {
    try {
      return { id: req.id, ok: true, value: await this.run(req) };
    } catch (err) {
      const name = err instanceof WasmLoadError ? "WasmLoadError" : "KeyringError";
      const message = err instanceof Error ? err.message : String(err);
      return { id: req.id, ok: false, name, message };
    }
  }

  private keyring(handle: number | undefined): Keyring {
    const keyring = handle === undefined ? undefined : this.keyrings.get(handle);
    if (!keyring) throw new Error("鍵束は破棄済みです");
    return keyring;
  }

  private async run({ op, handle, args }: KeyringRequest): Promise<unknown> {
    switch (op) {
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
          const keyring = Keyring.derive(password, secretKey, memoryKib, iterations, parallelism, salt);
          const h = this.nextHandle++;
          this.keyrings.set(h, keyring);
          return h;
        } finally {
          wipe(password, secretKey);
        }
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
      case "take_auth_key":
        return keyring.take_auth_key();
      case "open_vault": {
        // 前の Vault Key を捨ててから開き直す。開けなければ `false`（その Vault は復号できない）。
        // ローテーション中の新しい鍵は残す（切り替えの応答の確かめに要る。ADR 0013）。
        const [vaultId, keyEpoch, wrapped] = args as [string, number, string];
        keyring.close_vault(vaultId);
        try {
          keyring.unlock_vault(vaultId, BigInt(keyEpoch), wrapped);
          return true;
        } catch {
          return false;
        }
      }
      case "close_vault":
        keyring.close_vault(args[0] as string);
        return undefined;
      case "forget_vault":
        keyring.forget_vault(args[0] as string);
        return undefined;
      case "create_vault_key":
        return keyring.create_vault_key(args[0] as string);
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
        return keyring.begin_rotation(handle, vaultId, BigInt(keyEpoch));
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
