/**
 * テストのアカウントを、CLI・WebUI と同じ暗号（serk-wasm）で作る。モックサーバ（単体テスト）と、
 * 手元の `serk-server`（e2e）の両方に使う。WASM は呼ぶ前に読み込んでおくこと。
 *
 * 「別の端末」の操作（アイテムの更新、Vault Key のローテーション）も、ここから普通のセッションで行う。
 */
import { ApiClient, type ServerItem, type ServerVault, type WrapBinding } from "@web/api/client";
import { fromBase64Url, jsonBytes, randomBytes, randomId, toBase64Url, utf8 } from "@web/lib/encoding";
import { switchToKeyHierarchyV2 } from "@web/test/keyHierarchy";
import type { ItemPayload } from "@web/vault/types";
import { KdfFirstStage, format_secret_key, generate_master_kdf_salt, generate_secret_key, type Keyring } from "@web/wasm";

export type SeedVault = { name: string; sensitive?: boolean; items: { title: string; username: string; password: string; urls?: string[] }[] };

export type Seeded = {
  email: string;
  password: string;
  /** 表記した Secret Key（`XXXXX-...`）。 */
  secretKey: string;
  vaults: { id: string; name: string; items: { id: string; title: string; password: string }[] }[];
  /** 普通のセッションでログインした「別の端末」。 */
  other: OtherDevice;
  /** Vault の ID → 鍵の世代 1 の Vault Key（常駐エージェントのふりをするテストが包むため）。 */
  vaultKeys: Record<string, Uint8Array>;
};

export function loginPayload(title: string, username: string, password: string, urls = ["https://example.com/login"]): ItemPayload {
  return {
    schema_version: 1,
    kind: "login",
    title,
    tags: [],
    notes: "",
    sections: [
      {
        name: "",
        fields: [
          { name: "username", value: username, type: "text", protected: false },
          { name: "password", value: password, type: "hidden", protected: true },
          ...urls.map((value) => ({ name: "url", value, type: "url", protected: false })),
        ],
      },
    ],
  };
}

/** 普通のセッションでログインし、Master Key を持つ別の端末（CLI・WebUI の代わり）。 */
export class OtherDevice {
  constructor(
    readonly api: ApiClient,
    readonly keyring: Keyring,
    /**
     * Vault Key のラップを書く要求に付ける欄（版 1 は Master Key の世代、版 2 は Account Key の ID。Account Key の
     * 作り直しのあいだは保留の ID）。
     */
    private binding: WrapBinding,
    /** 本人の確かめに送る Auth Key（base64url。Account Key の作り直しを始めるとき）。 */
    private readonly authKey: string = "",
  ) {}

  /**
   * Account Key の作り直し（ADR 0019）を始める。保留の Account Key を作って今の Master Key で包み、送る。
   * サーバはすべてのセッションを失効させる（拡張用も）ので、この端末は応答のトークンに入れ替える。
   * 保留の Account Key の ID を返す。
   */
  async beginAccountKeyRotation(): Promise<string> {
    const state = await this.api.masterKdf();
    const id = this.keyring.create_next_account_key();
    await this.api.beginAccountKeyRotation({
      current_auth_key: this.authKey,
      expected_account_key_id: state.account_key_id!,
      expected_generation: state.master_key_generation,
      remove_passkeys: [],
      pending_account_key_id: id,
      pending_wrapped_account_key: this.keyring.wrap_next_account_key_for(this.keyring),
    });
    this.binding = { key_hierarchy: 2, account_key_id: id };
    return id;
  }

  /** 作り直しを確定する（全 Vault をローテーションしたあと）。確定した Account Key を鍵束でも確定に移す。 */
  async finalizeAccountKeyRotation(): Promise<void> {
    const id = this.keyring.next_account_key_id()!;
    const before = await this.api.masterKdf();
    await this.api.finalizeAccountKeyRotation(id, before.master_key_generation);
    const after = await this.api.masterKdf();
    this.keyring.commit_next_account_key(id, after.wrapped_account_key!);
    this.binding = { key_hierarchy: 2, account_key_id: id };
  }

  /** 作り直しを取りやめる（1 つも Vault を切り替えていないとき）。 */
  async abortAccountKeyRotation(): Promise<void> {
    const id = this.keyring.next_account_key_id()!;
    await this.api.abortAccountKeyRotation(id);
    this.keyring.discard_next_account_key();
    this.binding = { key_hierarchy: 2, account_key_id: this.keyring.account_key_id()! };
  }

  async vault(id: string): Promise<ServerVault> {
    return this.api.vault(id);
  }

  /** 全件の同期で、Vault のアイテムの今の暗号文を取る。 */
  async items(vaultId: string): Promise<ServerItem[]> {
    const out = new Map<string, ServerItem>();
    let since = 0;
    let continuation: string | null = null;
    for (;;) {
      const page = await this.api.sync(since, continuation);
      for (const i of page.items) if (i.vault_id === vaultId) out.set(i.id, i);
      since = page.cursor;
      continuation = page.continuation ?? null;
      if (!page.has_more) break;
    }
    return [...out.values()];
  }

  /** アイテムの中身を書き換える（版番号を 1 進める）。 */
  async updateItem(vaultId: string, itemId: string, payload: ItemPayload): Promise<ServerItem> {
    const current = (await this.items(vaultId)).find((i) => i.id === itemId)!;
    const v = await this.vault(vaultId);
    const old = this.keyring.decrypt_item(vaultId, itemId, BigInt(current.revision), current.encrypted_payload);
    const encryptedRevision = this.keyring.encrypt_item_revision(vaultId, itemId, BigInt(current.revision), old);
    old.fill(0);
    const bytes = jsonBytes(payload);
    const encrypted = this.keyring.encrypt_item(vaultId, itemId, BigInt(current.revision + 1), bytes);
    bytes.fill(0);
    return this.api.updateItem(vaultId, itemId, current.version, {
      encrypted_payload: encrypted,
      revision: current.revision + 1,
      encrypted_revision: encryptedRevision,
      key_epoch: v.key_epoch,
    });
  }

  /** Vault Key をローテーションする（ADR 0013）。新しい鍵の世代を返す。 */
  async rotate(vaultId: string): Promise<number> {
    const v = await this.vault(vaultId);
    const next = v.key_epoch + 1;
    const handle = `rotate-${vaultId}-${next}`;
    const wrapped = this.keyring.begin_rotation(handle, vaultId, BigInt(next));
    const metadata = this.keyring.reencrypt_vault_metadata(handle, v.encrypted_metadata);
    const begun = await this.api.beginRotation(vaultId, v.version, {
      key_epoch: next,
      wrapped_key: wrapped,
      encrypted_metadata: metadata,
      ...this.binding,
    });
    const items = new Map((await this.items(vaultId)).map((i) => [i.id, i]));
    const pieces = begun.missing.map((id) => {
      const item = items.get(id)!;
      return {
        id,
        version: item.version,
        encrypted_payload: this.keyring.reencrypt_item(handle, id, BigInt(item.revision), item.encrypted_payload),
      };
    });
    if (pieces.length > 0) await this.api.stageRotation(vaultId, begun.rotation_id, pieces);
    // 履歴（アイテムを更新したときのもの）も、足りなければ暗号化し直して送る。
    for (let round = 0; round < 3; round++) {
      const status = await this.api.rotation(vaultId);
      if (!status || status.missing.length === 0) break;
      await this.stageRevisions(handle, vaultId, begun.rotation_id, status.missing, items);
    }
    await this.api.commitRotation(vaultId, v.version, begun.rotation_id);
    // 自分の鍵束も新しい鍵に切り替える。
    this.keyring.close_vault(vaultId);
    const after = await this.vault(vaultId);
    if (after.account_key_id != null && after.account_key_id === this.keyring.next_account_key_id()) {
      this.keyring.unlock_vault_with_next_account_key(vaultId, BigInt(after.key_epoch), after.wrapped_key);
    } else if (this.keyring.account_key_id() !== undefined) {
      this.keyring.unlock_vault_with_account_key(vaultId, BigInt(after.key_epoch), after.wrapped_key);
    } else {
      this.keyring.unlock_vault(vaultId, BigInt(after.key_epoch), after.wrapped_key);
    }
    this.keyring.forget_rotation(handle);
    return next;
  }

  private async stageRevisions(
    handle: string,
    vaultId: string,
    rotationId: string,
    missing: string[],
    items: Map<string, ServerItem>,
  ): Promise<void> {
    const pieces = [];
    for (const id of missing) {
      const item = items.get(id);
      if (!item) continue;
      for (const r of await this.api.revisions(vaultId, id)) {
        pieces.push({
          id,
          version: item.version,
          revision_number: r.revision_number,
          encrypted_payload: this.keyring.reencrypt_item_revision(handle, id, BigInt(r.revision_number), r.encrypted_payload),
        });
      }
    }
    if (pieces.length > 0) await this.api.stageRotation(vaultId, rotationId, pieces);
  }
}

/**
 * アカウントを登録し、Vault とアイテムを作る。サーバに第 2 段の目標があれば、第 2 段を持つ
 * アカウントにする（WebUI の登録と同じ）。`keyHierarchy: 2` なら、作ったあとで鍵の階層を版 2 に
 * 切り替える（CLI の切り替えの代わり。サーバに第 2 段の目標が要る）。
 */
export async function seedAccount(
  baseUrl: string,
  email: string,
  password: string,
  vaults: SeedVault[],
  options: { keyHierarchy?: 1 | 2 } = {},
): Promise<Seeded> {
  const api = new ApiClient({ baseUrl, credentials: "omit" });
  const cost = await api.kdfParams(email);
  const kdf = { memory_kib: cost.memory_kib, iterations: cost.iterations, parallelism: cost.parallelism, salt: toBase64Url(randomBytes(16)) };
  const target = await api.registrationParams();
  const masterKdf = target === null ? null : { ...target, salt: toBase64Url(generate_master_kdf_salt()) };

  const secretBytes = generate_secret_key();
  const secretKey = format_secret_key(secretBytes);
  const pw = utf8(password);
  const stage = KdfFirstStage.derive(pw, secretBytes, kdf.memory_kib, kdf.iterations, kdf.parallelism, fromBase64Url(kdf.salt));
  pw.fill(0);
  secretBytes.fill(0);
  const auth = toBase64Url(stage.take_auth_key());
  const keyring =
    masterKdf === null
      ? stage.keyring_v1()
      : stage.keyring_v2(masterKdf.memory_kib, masterKdf.iterations, masterKdf.parallelism, fromBase64Url(masterKdf.salt));
  // 常駐エージェントのふりをするテストのために、作った Vault Key を取り出せる鍵束をもう 1 つ作る
  const exporter =
    masterKdf === null
      ? stage.keyring_v1()
      : stage.keyring_v2(masterKdf.memory_kib, masterKdf.iterations, masterKdf.parallelism, fromBase64Url(masterKdf.salt));
  stage.free();
  await api.register(email, kdf, auth, masterKdf);
  await api.login(email, auth, "seed");
  const generation = (await api.masterKdf()).master_key_generation;

  const created: Seeded["vaults"] = [];
  for (const spec of vaults) {
    const id = randomId();
    const wrapped = keyring.create_vault_key(id);
    exporter.unlock_vault(id, 1n, wrapped);
    const meta = jsonBytes({ name: spec.name, description: "", ...(spec.sensitive ? { sensitive: true } : {}) });
    const vault = await api.createVault({
      id,
      encrypted_metadata: keyring.encrypt_vault_metadata(id, meta),
      wrapped_key: wrapped,
      master_key_generation: generation,
    });
    const items = [];
    for (const item of spec.items) {
      const itemId = randomId();
      const bytes = jsonBytes(loginPayload(item.title, item.username, item.password, item.urls));
      await api.createItem(id, {
        id: itemId,
        encrypted_payload: keyring.encrypt_item(id, itemId, 1n, bytes),
        revision: 1,
        vault_generation: vault.generation,
        key_epoch: 1,
      });
      bytes.fill(0);
      items.push({ id: itemId, title: item.title, password: item.password });
    }
    created.push({ id, name: spec.name, items });
  }
  let binding: WrapBinding = { master_key_generation: generation };
  if (options.keyHierarchy === 2) {
    if (masterKdf === null) throw new Error("版 2 には第 2 段の目標が要ります");
    const servers = await Promise.all(created.map((v) => api.vault(v.id)));
    // CLI の切り替えの代わり。版 2 への切り替えを受け付けるサーバでだけ通る。
    const accountKeyId = await switchToKeyHierarchyV2(api, keyring, servers, generation, masterKdf);
    binding = { key_hierarchy: 2, account_key_id: accountKeyId };
  }
  exporter.drop_master();
  const vaultKeys: Record<string, Uint8Array> = {};
  for (const v of created) vaultKeys[v.id] = exporter.export_vault_key(v.id);
  exporter.free();
  return { email, password, secretKey, vaults: created, other: new OtherDevice(api, keyring, binding, auth), vaultKeys };
}
