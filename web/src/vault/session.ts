/**
 * ログインしているあいだの、鍵・同期・暗号化・編集をまとめるセッション。
 *
 * - 鍵は WASM の `Keyring` の中にだけある。ロックとログアウトでは `clear()` と `free()` で
 *   ゼロ化して捨て、復号した平文（Vault の名前、アイテム）もメモリから外す
 * - 平文や鍵を Web Storage・IndexedDB に置かない。リロードすればログインからやり直しになる
 * - 同期は `GET /api/v1/sync` を `has_more` が `false` になるまで呼び、各ページで
 *   `deleted` → `vaults` → `items` の順に当てる
 *
 * JavaScript の文字列はゼロ化できないので、画面に出すために復号した値は、参照を外したあと
 * ガベージコレクションに任せる。WASM から受け取った平文の `Uint8Array` はすぐに `fill(0)` する。
 */
import { ApiClient, ApiError, type KdfParams, type ServerItem, type ServerVault, type SyncPage } from "../api/client";
import { fromBase64Url, jsonBytes, randomBytes, randomId, readJsonAndWipe, toBase64Url, utf8 } from "../lib/encoding";
import { formatSecretKey, parseSecretKey } from "../lib/secretKey";
import { Keyring, generate_secret_key, loadWasm } from "../wasm";
import { searchableText } from "./search";
import type { ItemPayload, VaultMetadata } from "./types";

export type VaultEntry = {
  id: string;
  server: ServerVault;
  meta: VaultMetadata | null;
};

export type ItemEntry = {
  id: string;
  vaultId: string;
  server: ServerItem;
  /** 復号できなければ `null`。 */
  payload: ItemPayload | null;
  /** 検索用に正規化した文字列（秘密の型の値は含めない）。 */
  index: string;
};

export type RevisionEntry = {
  revisionNumber: number;
  createdAt: number;
  payload: ItemPayload | null;
};

export type Snapshot = {
  locked: boolean;
  vaults: VaultEntry[];
  items: ItemEntry[];
};

/** 利用者に見せるエラー。`message` をそのまま画面に出す。 */
export class UserError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UserError";
  }
}

/** 保存しようとした版が古かった（ほかの端末で変更された）。最新の内容は取り直してある。 */
export class ConflictError extends UserError {
  constructor(message: string) {
    super(message);
    this.name = "ConflictError";
  }
}

const SALT_BYTES = 16;

function itemKey(vaultId: string, itemId: string): string {
  return `${vaultId}/${itemId}`;
}

/** 認証まわりの API のエラーを、利用者に見せる文にする。 */
export function describeAuthError(err: unknown): string {
  if (err instanceof UserError) return err.message;
  if (err instanceof ApiError) {
    switch (err.status) {
      case 401:
        return "メールアドレス、マスターパスワード、Secret Key のいずれかが正しくありません。";
      case 409:
        return "このメールアドレスは登録済みです。";
      case 429:
        return "ログインの試行回数が上限に達しました。しばらくしてからやり直してください。";
      case 503:
        return "サーバが混み合っています。しばらくしてからやり直してください。";
      default:
        return `サーバでエラーが発生しました（${err.code}）。`;
    }
  }
  if (err instanceof TypeError) return "サーバに接続できません。";
  return "エラーが発生しました。";
}

async function sha256(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes as Uint8Array<ArrayBuffer>);
  return toBase64Url(new Uint8Array(digest));
}

/** マスターパスワードと Secret Key から鍵束を作る。入力のバイト列はゼロで埋める。 */
async function deriveKeyring(password: string, secretKeyText: string, kdf: KdfParams): Promise<Keyring> {
  const secretKey = parseSecretKey(secretKeyText);
  if (!secretKey) throw new UserError("Secret Key の形式が正しくありません。");
  await loadWasm();
  const passwordBytes = utf8(password);
  try {
    return Keyring.derive(
      passwordBytes,
      secretKey,
      kdf.memory_kib,
      kdf.iterations,
      kdf.parallelism,
      fromBase64Url(kdf.salt),
    );
  } finally {
    passwordBytes.fill(0);
    secretKey.fill(0);
  }
}

/** 鍵束から Auth Key を取り出し、base64url と、ロック解除の照合に使う SHA-256 を返す。 */
async function takeAuthKey(keyring: Keyring): Promise<{ encoded: string; digest: string }> {
  const authKey = keyring.take_auth_key();
  try {
    return { encoded: toBase64Url(authKey), digest: await sha256(authKey) };
  } finally {
    authKey.fill(0);
  }
}

/**
 * 新しいアカウントを登録し、Secret Key（表記した文字列）を返す。
 *
 * KDF のコストは、サーバが `kdf-params` で返す既定の値に合わせ、ソルトはここで新しく作る。
 */
export async function registerAccount(api: ApiClient, email: string, password: string): Promise<string> {
  await loadWasm();
  const defaults = await api.kdfParams(email);
  const kdf: KdfParams = { ...defaults, salt: toBase64Url(randomBytes(SALT_BYTES)) };
  const secretBytes = generate_secret_key();
  const secretKey = formatSecretKey(secretBytes);
  secretBytes.fill(0);
  const keyring = await deriveKeyring(password, secretKey, kdf);
  try {
    const { encoded } = await takeAuthKey(keyring);
    await api.register(email, kdf, encoded);
  } finally {
    keyring.clear();
    keyring.free();
  }
  return secretKey;
}

export class VaultSession {
  readonly api: ApiClient;
  readonly email: string;
  private keyring: Keyring | null;
  private readonly kdf: KdfParams;
  private readonly authDigest: string;
  private vaults = new Map<string, VaultEntry>();
  private items = new Map<string, ItemEntry>();
  private cursor = 0;
  private syncing: Promise<void> | null = null;
  private listeners = new Set<() => void>();
  private snapshot: Snapshot = { locked: false, vaults: [], items: [] };

  private constructor(api: ApiClient, email: string, kdf: KdfParams, keyring: Keyring, authDigest: string) {
    this.api = api;
    this.email = email;
    this.kdf = kdf;
    this.keyring = keyring;
    this.authDigest = authDigest;
  }

  /** `kdf-params` → 鍵導出 → `login` の順にログインする。 */
  static async login(
    api: ApiClient,
    email: string,
    password: string,
    secretKey: string,
    deviceName = "WebUI",
  ): Promise<VaultSession> {
    const kdf = await api.kdfParams(email);
    const keyring = await deriveKeyring(password, secretKey, kdf);
    try {
      const { encoded, digest } = await takeAuthKey(keyring);
      await api.login(email, encoded, deviceName);
      return new VaultSession(api, email, kdf, keyring, digest);
    } catch (err) {
      keyring.clear();
      keyring.free();
      throw err;
    }
  }

  // ---- 状態の購読（`useSyncExternalStore` 用） ----

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  getSnapshot = (): Snapshot => this.snapshot;

  private emit(): void {
    const byTitle = (a: ItemEntry, b: ItemEntry) =>
      (a.payload?.title ?? "").localeCompare(b.payload?.title ?? "", "ja");
    this.snapshot = {
      locked: this.keyring === null,
      vaults: [...this.vaults.values()].sort((a, b) =>
        (a.meta?.name ?? a.id).localeCompare(b.meta?.name ?? b.id, "ja"),
      ),
      items: [...this.items.values()].sort(byTitle),
    };
    for (const l of this.listeners) l();
  }

  get locked(): boolean {
    return this.keyring === null;
  }

  private requireKeyring(): Keyring {
    if (!this.keyring) throw new UserError("ロックされています。");
    return this.keyring;
  }

  /** 鍵と復号した内容を捨てる。トークンは残すので、ロック解除ではログインし直さない。 */
  lock(): void {
    if (this.keyring) {
      this.keyring.clear();
      this.keyring.free();
      this.keyring = null;
    }
    this.vaults.clear();
    this.items.clear();
    this.cursor = 0;
    this.emit();
  }

  /** マスターパスワードと Secret Key で鍵を導出し直し、全件を同期し直す。 */
  async unlock(password: string, secretKey: string): Promise<void> {
    const keyring = await deriveKeyring(password, secretKey, this.kdf);
    const { digest } = await takeAuthKey(keyring);
    if (digest !== this.authDigest) {
      keyring.clear();
      keyring.free();
      throw new UserError("マスターパスワードか Secret Key が正しくありません。");
    }
    this.keyring = keyring;
    this.emit();
    await this.sync();
  }

  /** サーバのセッションを失効させ、鍵と内容を捨てる。 */
  async logout(): Promise<void> {
    this.lock();
    await this.api.logout().catch(() => undefined);
  }

  // ---- 同期 ----

  /** 前回の続きから差分を取り込む。同時に呼ばれたら 1 回にまとめる。 */
  sync(): Promise<void> {
    this.syncing ??= this.runSync().finally(() => {
      this.syncing = null;
    });
    return this.syncing;
  }

  private async runSync(): Promise<void> {
    for (;;) {
      let page: SyncPage;
      try {
        page = await this.api.sync(this.cursor);
      } catch (err) {
        if (err instanceof ApiError && err.status === 410 && this.cursor !== 0) {
          // サーバの同期カウンタより先にいる（DB を戻したなど）。全件を取り直す。
          this.vaults.clear();
          this.items.clear();
          this.cursor = 0;
          continue;
        }
        throw err;
      }
      if (!this.keyring) return; // 取っているあいだにロックされた
      this.applyPage(page);
      this.cursor = page.cursor;
      this.emit();
      if (!page.has_more) return;
    }
  }

  private applyPage(page: SyncPage): void {
    const keyring = this.requireKeyring();
    for (const d of page.deleted) {
      if (d.item_id === null) {
        this.vaults.delete(d.vault_id);
        keyring.forget_vault(d.vault_id);
        for (const [key, item] of this.items) {
          if (item.vaultId === d.vault_id) this.items.delete(key);
        }
      } else {
        this.items.delete(itemKey(d.vault_id, d.item_id));
      }
    }
    for (const v of page.vaults) {
      const prev = this.vaults.get(v.id);
      const keyChanged = !prev || prev.server.wrapped_key !== v.wrapped_key || !keyring.has_vault(v.id);
      let meta = prev?.meta ?? null;
      if (keyChanged) {
        try {
          keyring.unlock_vault(v.id, v.wrapped_key);
        } catch {
          keyring.forget_vault(v.id);
        }
      }
      if (keyChanged || prev?.server.encrypted_metadata !== v.encrypted_metadata) {
        meta = this.decryptMeta(v);
      }
      this.vaults.set(v.id, { id: v.id, server: v, meta });
    }
    for (const i of page.items) {
      const key = itemKey(i.vault_id, i.id);
      const prev = this.items.get(key);
      let payload = prev?.payload ?? null;
      if (!prev || prev.server.encrypted_payload !== i.encrypted_payload || payload === null) {
        payload = this.decryptItem(i);
      }
      this.items.set(key, {
        id: i.id,
        vaultId: i.vault_id,
        server: i,
        payload,
        index: payload ? searchableText(payload) : "",
      });
    }
  }

  private decryptMeta(v: ServerVault): VaultMetadata | null {
    const keyring = this.requireKeyring();
    if (!keyring.has_vault(v.id)) return null;
    try {
      return readJsonAndWipe<VaultMetadata>(keyring.decrypt_vault_metadata(v.id, v.encrypted_metadata));
    } catch {
      return null;
    }
  }

  private decryptItem(i: ServerItem): ItemPayload | null {
    const keyring = this.requireKeyring();
    if (!keyring.has_vault(i.vault_id)) return null;
    try {
      return readJsonAndWipe<ItemPayload>(keyring.decrypt_item(i.vault_id, i.id, i.encrypted_payload));
    } catch {
      return null;
    }
  }

  // ---- 取得 ----

  item(vaultId: string, itemId: string): ItemEntry | undefined {
    return this.items.get(itemKey(vaultId, itemId));
  }

  // ---- 変更 ----

  /** 変更の API の 409 を扱う。最新の内容を取り直してから、利用者向けのエラーにする。 */
  private async conflict(err: unknown, message: string): Promise<never> {
    if (err instanceof ApiError && err.status === 409) {
      await this.sync().catch(() => undefined);
      if (err.code === "vault_generation_mismatch") {
        throw new ConflictError("Vault がほかの端末で作り直されたため、ほかの端末で変更されたため、最新の内容を読み込みました。");
      }
      throw new ConflictError(message);
    }
    if (err instanceof ApiError && err.status === 413) {
      throw new UserError("アイテムが大きすぎるため保存できません。");
    }
    throw err;
  }

  private encryptItem(vaultId: string, itemId: string, payload: ItemPayload): string {
    const bytes = jsonBytes(payload);
    try {
      return this.requireKeyring().encrypt_item(vaultId, itemId, bytes);
    } finally {
      bytes.fill(0);
    }
  }

  async createVault(name: string): Promise<string> {
    const keyring = this.requireKeyring();
    const id = randomId();
    const wrapped = keyring.create_vault_key(id);
    try {
      const metaBytes = jsonBytes({ name, description: "" } satisfies VaultMetadata);
      let encryptedMetadata: string;
      try {
        encryptedMetadata = keyring.encrypt_vault_metadata(id, metaBytes);
      } finally {
        metaBytes.fill(0);
      }
      await this.api.createVault({ id, encrypted_metadata: encryptedMetadata, wrapped_key: wrapped });
    } catch (err) {
      keyring.forget_vault(id);
      throw err;
    }
    await this.sync();
    return id;
  }

  async createItem(vaultId: string, payload: ItemPayload): Promise<string> {
    const vault = this.vaults.get(vaultId);
    if (!vault) throw new UserError("Vault が見つかりません。");
    const id = randomId();
    const encrypted = this.encryptItem(vaultId, id, payload);
    try {
      await this.api.createItem(vaultId, {
        id,
        encrypted_payload: encrypted,
        vault_generation: vault.server.generation,
      });
    } catch (err) {
      await this.conflict(err, "ほかの端末で変更されたため、最新の内容を読み込みました。");
    }
    await this.sync();
    return id;
  }

  /**
   * アイテムを上書きする。更新前の中身は、版番号（更新前の `version`）を AAD に入れて
   * 履歴用に暗号化し直して一緒に送る（ADR 0008）。
   */
  async updateItem(vaultId: string, itemId: string, payload: ItemPayload, baseVersion?: number): Promise<void> {
    const current = this.item(vaultId, itemId);
    if (!current?.payload) throw new UserError("アイテムが見つかりません。");
    const version = current.server.version;
    if (baseVersion !== undefined && baseVersion !== version) {
      throw new ConflictError("ほかの端末で変更されたため、最新の内容を読み込みました。");
    }
    const keyring = this.requireKeyring();
    const encrypted = this.encryptItem(vaultId, itemId, payload);
    const before = jsonBytes(current.payload);
    let revision: string;
    try {
      revision = keyring.encrypt_item_revision(vaultId, itemId, BigInt(version), before);
    } finally {
      before.fill(0);
    }
    try {
      await this.api.updateItem(vaultId, itemId, version, {
        encrypted_payload: encrypted,
        encrypted_revision: revision,
      });
    } catch (err) {
      await this.conflict(
        err,
        "ほかの端末で変更されたため、最新の内容を読み込みました。",
      );
    }
    await this.sync();
  }

  async trashItem(vaultId: string, itemId: string): Promise<void> {
    const current = this.item(vaultId, itemId);
    if (!current) throw new UserError("アイテムが見つかりません。");
    try {
      await this.api.deleteItem(vaultId, itemId, current.server.version);
    } catch (err) {
      await this.conflict(err, "ほかの端末で変更されたため、最新の内容を読み込みました。");
    }
    await this.sync();
  }

  async restoreItem(vaultId: string, itemId: string): Promise<void> {
    const current = this.item(vaultId, itemId);
    if (!current) throw new UserError("アイテムが見つかりません。");
    try {
      await this.api.restoreItem(vaultId, itemId, current.server.version);
    } catch (err) {
      await this.conflict(err, "ほかの端末で変更されたため、最新の内容を読み込みました。");
    }
    await this.sync();
  }

  async purgeItem(vaultId: string, itemId: string): Promise<void> {
    const current = this.item(vaultId, itemId);
    if (!current) throw new UserError("アイテムが見つかりません。");
    try {
      await this.api.deleteItem(vaultId, itemId, current.server.version, true);
    } catch (err) {
      await this.conflict(err, "ほかの端末で変更されたため、最新の内容を読み込みました。");
    }
    await this.sync();
  }

  /** 履歴を取り、版番号を AAD に入れて復号する（新しい順）。 */
  async revisions(vaultId: string, itemId: string): Promise<RevisionEntry[]> {
    const list = await this.api.revisions(vaultId, itemId);
    const keyring = this.requireKeyring();
    const decrypt = (revisionNumber: number, envelope: string): ItemPayload | null => {
      try {
        return readJsonAndWipe<ItemPayload>(
          keyring.decrypt_item_revision(vaultId, itemId, BigInt(revisionNumber), envelope),
        );
      } catch {
        return null;
      }
    };
    return list.map((r) => ({
      revisionNumber: r.revision_number,
      createdAt: r.created_at,
      payload: decrypt(r.revision_number, r.encrypted_payload),
    }));
  }
}
