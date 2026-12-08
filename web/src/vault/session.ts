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
import { Keyring, WasmLoadError, generate_secret_key, loadWasm } from "../wasm";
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
  /** 直近の同期に失敗した（変更そのものは保存済み）。次の同期に成功すれば `false` に戻る。 */
  syncFailed: boolean;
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

const COLLATOR = new Intl.Collator("ja");

const CONFLICT_MESSAGE = "ほかの端末で変更されたため、最新の内容を読み込みました。";

function itemKey(vaultId: string, itemId: string): string {
  return `${vaultId}/${itemId}`;
}

/** 認証まわりの API のエラーを、利用者に見せる文にする。 */
export function describeAuthError(err: unknown): string {
  if (err instanceof UserError || err instanceof WasmLoadError) return err.message;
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

/** 新しい Secret Key を作り、表記した文字列で返す（登録の前に利用者に保管してもらう）。 */
export function newSecretKey(): string {
  const bytes = generate_secret_key();
  try {
    return formatSecretKey(bytes);
  } finally {
    bytes.fill(0);
  }
}

/**
 * 利用者が保管した Secret Key で、新しいアカウントを登録する。
 *
 * KDF のコストは、サーバが `kdf-params` で返す既定の値に合わせ、ソルトはここで新しく作る。
 * 応答が失われたときも、同じ Secret Key で呼び直せる（登録済みなら 409 になり、その Secret Key で
 * ログインできる）。
 */
export async function registerAccount(
  api: ApiClient,
  email: string,
  password: string,
  secretKey: string,
): Promise<void> {
  await loadWasm();
  const defaults = await api.kdfParams(email);
  const kdf: KdfParams = { ...defaults, salt: toBase64Url(randomBytes(SALT_BYTES)) };
  const keyring = await deriveKeyring(password, secretKey, kdf);
  try {
    const { encoded } = await takeAuthKey(keyring);
    await api.register(email, kdf, encoded);
  } finally {
    keyring.clear();
    keyring.free();
  }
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
  private syncFailed = false;
  /** ロックとログアウトのたびに進める。進む前に始めた同期とロック解除の結果は捨てる。 */
  private epoch = 0;
  private loggedOut = false;
  private listeners = new Set<() => void>();
  private snapshot: Snapshot = { locked: false, syncFailed: false, vaults: [], items: [] };

  private constructor(api: ApiClient, email: string, kdf: KdfParams, keyring: Keyring, authDigest: string) {
    this.api = api;
    this.email = email;
    this.kdf = kdf;
    this.keyring = keyring;
    this.authDigest = authDigest;
  }

  /**
   * `kdf-params` → 鍵導出 → `login` → 初回の同期までを 1 つの処理として行う。
   * 途中で失敗したら、発行されたセッションを失効させ、鍵束を捨てる。
   */
  static async login(
    api: ApiClient,
    email: string,
    password: string,
    secretKey: string,
    deviceName = "WebUI",
  ): Promise<VaultSession> {
    const kdf = await api.kdfParams(email);
    const keyring = await deriveKeyring(password, secretKey, kdf);
    let session: VaultSession;
    try {
      const { encoded, digest } = await takeAuthKey(keyring);
      await api.login(email, encoded, deviceName);
      session = new VaultSession(api, email, kdf, keyring, digest);
    } catch (err) {
      keyring.clear();
      keyring.free();
      throw err;
    }
    try {
      await session.sync();
    } catch (err) {
      await session.logout();
      throw err;
    }
    return session;
  }

  // ---- 状態の購読（`useSyncExternalStore` 用） ----

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  getSnapshot = (): Snapshot => this.snapshot;

  private emit(): void {
    // `localeCompare(…, "ja")` は呼ぶたびに照合の表を作るので、数千件を並べると遅い。1 つを使い回す。
    const compare = COLLATOR.compare;
    this.snapshot = {
      locked: this.keyring === null,
      syncFailed: this.syncFailed,
      vaults: [...this.vaults.values()].sort((a, b) => compare(a.meta?.name ?? a.id, b.meta?.name ?? b.id)),
      items: [...this.items.values()].sort((a, b) => compare(a.payload?.title ?? "", b.payload?.title ?? "")),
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

  /**
   * 鍵と復号した内容を捨てる。トークンは残すので、ロック解除ではログインし直さない。
   * 進行中の同期の応答は捨て、ロック解除ではカーソル 0 から同期し直す。
   */
  lock(): void {
    this.epoch += 1;
    if (this.keyring) {
      this.keyring.clear();
      this.keyring.free();
      this.keyring = null;
    }
    this.vaults.clear();
    this.items.clear();
    this.cursor = 0;
    this.syncing = null;
    this.syncFailed = false;
    this.emit();
  }

  /** マスターパスワードと Secret Key で鍵を導出し直し、全件を同期し直す。 */
  async unlock(password: string, secretKey: string): Promise<void> {
    if (this.loggedOut) throw new UserError("ログアウトしました。");
    const epoch = this.epoch;
    const keyring = await deriveKeyring(password, secretKey, this.kdf);
    let digest: string;
    try {
      digest = (await takeAuthKey(keyring)).digest;
    } catch (err) {
      keyring.clear();
      keyring.free();
      throw err;
    }
    // 待っているあいだにログアウト・ロック・別のロック解除があったら、この結果は使わない。
    if (epoch !== this.epoch || this.loggedOut || this.keyring) {
      keyring.clear();
      keyring.free();
      throw new UserError("ロック解除をキャンセルしました。");
    }
    if (digest !== this.authDigest) {
      keyring.clear();
      keyring.free();
      throw new UserError("マスターパスワードか Secret Key が正しくありません。");
    }
    this.keyring = keyring;
    this.emit();
    await this.sync();
  }

  /** サーバのセッションを失効させ、鍵と内容を捨てる。進行中のロック解除は取り消す。 */
  async logout(): Promise<void> {
    this.loggedOut = true;
    this.lock();
    await this.api.logout().catch(() => undefined);
  }

  // ---- 同期 ----

  /** 前回の続きから差分を取り込む。同時に呼ばれたら 1 回にまとめる。 */
  sync(): Promise<void> {
    if (!this.syncing) {
      const epoch = this.epoch;
      const run: Promise<void> = this.runSync(epoch)
        .then(
          () => this.setSyncFailed(epoch, false),
          (err: unknown) => {
            this.setSyncFailed(epoch, true);
            throw err;
          },
        )
        .finally(() => {
          if (this.syncing === run) this.syncing = null;
        });
      this.syncing = run;
    }
    return this.syncing;
  }

  private setSyncFailed(epoch: number, failed: boolean): void {
    if (epoch !== this.epoch || this.syncFailed === failed) return;
    this.syncFailed = failed;
    this.emit();
  }

  /**
   * 変更を保存したあとの同期。進行中の同期（保存より前に取った応答かもしれない）が終わってから
   * 取り直す。失敗しても変更そのものは保存済みなので、例外にせず `syncFailed` で知らせる。
   */
  private async syncAfterChange(): Promise<void> {
    await this.syncing?.catch(() => undefined);
    await this.sync().catch(() => undefined);
  }

  private async runSync(epoch: number): Promise<void> {
    for (;;) {
      let page: SyncPage;
      try {
        page = await this.api.sync(this.cursor);
      } catch (err) {
        if (epoch !== this.epoch) return;
        if (err instanceof ApiError && err.status === 410 && this.cursor !== 0) {
          // サーバの同期カウンタより先にいる（DB を戻したなど）。全件を取り直す。
          this.vaults.clear();
          this.items.clear();
          this.cursor = 0;
          continue;
        }
        throw err;
      }
      // 取っているあいだにロックされた（ロック解除のあとでも、ロック前の応答は当てない）。
      if (epoch !== this.epoch || !this.keyring) return;
      this.applyPage(page);
      this.cursor = page.cursor;
      this.emit();
      if (!page.has_more) return;
    }
  }

  private applyPage(page: SyncPage): void {
    this.requireKeyring();
    for (const d of page.deleted) {
      if (d.item_id === null) {
        this.removeVault(d.vault_id);
      } else {
        this.items.delete(itemKey(d.vault_id, d.item_id));
      }
    }
    for (const v of page.vaults) this.upsertVault(v);
    for (const i of page.items) this.upsertItem(i);
  }

  /**
   * サーバの Vault を当てる。手元より古い（保存の結果を当てたあとに届いた、前の同期の応答）なら当てない。
   * ラップ済みの Vault Key が変わったら、取り出し直し、その Vault の復号済みの内容を検証し直す。
   */
  private upsertVault(v: ServerVault): void {
    const keyring = this.requireKeyring();
    const prev = this.vaults.get(v.id);
    if (prev && prev.server.sync_cursor > v.sync_cursor) return;
    const keyChanged = !prev || prev.server.wrapped_key !== v.wrapped_key || !keyring.has_vault(v.id);
    if (keyChanged) {
      keyring.forget_vault(v.id);
      try {
        keyring.unlock_vault(v.id, v.wrapped_key);
      } catch {
        // 開けない鍵。この Vault の内容は復号できないものとして扱う。
      }
    }
    let meta = prev?.meta ?? null;
    if (keyChanged || prev?.server.encrypted_metadata !== v.encrypted_metadata) {
      meta = this.decryptMeta(v);
    }
    this.vaults.set(v.id, { id: v.id, server: v, meta });
    if (prev && keyChanged) {
      for (const [key, item] of this.items) {
        if (item.vaultId === v.id) this.items.set(key, this.entry(item.server, this.decryptItem(item.server)));
      }
    }
  }

  /** サーバのアイテムを当てる。手元より古い版なら当てない。 */
  private upsertItem(i: ServerItem): void {
    const key = itemKey(i.vault_id, i.id);
    const prev = this.items.get(key);
    if (prev && prev.server.version > i.version) return;
    let payload = prev?.payload ?? null;
    if (!prev || prev.server.encrypted_payload !== i.encrypted_payload || payload === null) {
      payload = this.decryptItem(i);
    }
    this.items.set(key, this.entry(i, payload));
  }

  private entry(i: ServerItem, payload: ItemPayload | null): ItemEntry {
    return { id: i.id, vaultId: i.vault_id, server: i, payload, index: payload ? searchableText(payload) : "" };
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
  //
  // 変更の API が返した結果をその場で当て、そのあと同期する。同期に失敗しても、変更は成功として扱う。

  /** 保存の結果を当てる。ロックされていたら当てない。 */
  private applyResult(apply: () => void): void {
    if (!this.keyring) return;
    apply();
    this.emit();
  }

  /**
   * 保存の結果（アイテム）を当てる。結果の版が、当て終えた同期のカーソル以下なのに手元に無ければ、
   * 同期がそのあとの削除（完全削除・Vault の削除）を当てたということなので、当てない。
   */
  private applyItemResult(i: ServerItem): void {
    this.applyResult(() => {
      if (!this.items.has(itemKey(i.vault_id, i.id)) && i.version <= this.cursor) return;
      this.upsertItem(i);
    });
  }

  /** 変更の API の 409 を扱う。最新の内容を取り直してから、利用者向けのエラーにする。 */
  private async conflict(err: unknown): Promise<never> {
    if (err instanceof ApiError && err.status === 409) {
      await this.syncAfterChange();
      if (err.code === "vault_generation_mismatch") {
        throw new ConflictError("Vault がほかの端末で作り直されたため、保存できませんでした。");
      }
      throw new ConflictError(CONFLICT_MESSAGE);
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
    let vault: ServerVault;
    try {
      const metaBytes = jsonBytes({ name, description: "" } satisfies VaultMetadata);
      let encryptedMetadata: string;
      try {
        encryptedMetadata = keyring.encrypt_vault_metadata(id, metaBytes);
      } finally {
        metaBytes.fill(0);
      }
      vault = await this.api.createVault({ id, encrypted_metadata: encryptedMetadata, wrapped_key: wrapped });
    } catch (err) {
      if (this.keyring === keyring) keyring.forget_vault(id);
      throw err;
    }
    this.applyResult(() => {
      // 同期がすでにこの Vault の削除を当てていたら、作成の結果で戻さない。
      if (!this.vaults.has(vault.id) && vault.sync_cursor <= this.cursor) return;
      this.upsertVault(vault);
    });
    await this.syncAfterChange();
    return id;
  }

  /**
   * Vault の名前を変える。説明などほかのメタデータは変えない。
   * `baseVersion` は利用者が名前の変更を始めた時点の Vault の `version`。
   */
  async renameVault(vaultId: string, name: string, baseVersion?: number): Promise<void> {
    const vault = this.vaults.get(vaultId);
    if (!vault) throw new UserError("Vault が見つかりません。");
    if (!vault.meta) throw new UserError("この Vault は復号できません。");
    const version = vault.server.version;
    if (baseVersion !== undefined && baseVersion !== version) {
      throw new ConflictError(CONFLICT_MESSAGE);
    }
    const metaBytes = jsonBytes({ ...vault.meta, name } satisfies VaultMetadata);
    let encryptedMetadata: string;
    try {
      encryptedMetadata = this.requireKeyring().encrypt_vault_metadata(vaultId, metaBytes);
    } finally {
      metaBytes.fill(0);
    }
    let updated: ServerVault;
    try {
      updated = await this.api.updateVault(vaultId, version, { encrypted_metadata: encryptedMetadata });
    } catch (err) {
      return this.conflict(err);
    }
    this.applyResult(() => {
      // 同期がすでにこの Vault の削除を当てていたら、名前の変更の結果で戻さない。
      if (!this.vaults.has(updated.id)) return;
      this.upsertVault(updated);
    });
    await this.syncAfterChange();
  }

  /**
   * Vault を中のアイテムと履歴ごと消す。
   *
   * サーバは、利用者が見ていた Vault の `version` と `sync_cursor` を照合する。ほかの端末で
   * Vault か中のアイテムが変わっていれば 409 になり、最新の内容を取り直して `ConflictError` にする
   * （利用者がまだ見ていないアイテムを消さない）。
   */
  async deleteVault(vaultId: string): Promise<void> {
    const vault = this.vaults.get(vaultId);
    if (!vault) throw new UserError("Vault が見つかりません。");
    try {
      await this.api.deleteVault(vaultId, vault.server.version, vault.server.sync_cursor);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        // ほかの端末ですでに消されていた。同期で削除を取り込む。
        await this.syncAfterChange();
        return;
      }
      return this.conflict(err);
    }
    this.applyResult(() => this.removeVault(vaultId));
    await this.syncAfterChange();
  }

  /** 手元から Vault と中のアイテムを外し、Vault Key を捨てる。 */
  private removeVault(vaultId: string): void {
    this.vaults.delete(vaultId);
    this.keyring?.forget_vault(vaultId);
    for (const [key, item] of this.items) {
      if (item.vaultId === vaultId) this.items.delete(key);
    }
  }

  async createItem(vaultId: string, payload: ItemPayload): Promise<string> {
    const vault = this.vaults.get(vaultId);
    if (!vault) throw new UserError("Vault が見つかりません。");
    const id = randomId();
    const encrypted = this.encryptItem(vaultId, id, payload);
    let item: ServerItem;
    try {
      item = await this.api.createItem(vaultId, {
        id,
        encrypted_payload: encrypted,
        vault_generation: vault.server.generation,
      });
    } catch (err) {
      return this.conflict(err);
    }
    this.applyItemResult(item);
    await this.syncAfterChange();
    return id;
  }

  /**
   * アイテムを上書きする。更新前の中身は、版番号（更新前の `version`）を AAD に入れて
   * 履歴用に暗号化し直して一緒に送る（ADR 0008）。
   *
   * `baseVersion` は、利用者が編集や履歴を開いた時点の版。手元の版がそれより進んでいたら、
   * 送らずに `ConflictError` にする（ほかの端末の変更を知らずに上書きしない）。
   */
  async updateItem(vaultId: string, itemId: string, payload: ItemPayload, baseVersion?: number): Promise<void> {
    const current = this.item(vaultId, itemId);
    if (!current?.payload) throw new UserError("アイテムが見つかりません。");
    const version = current.server.version;
    if (baseVersion !== undefined && baseVersion !== version) {
      throw new ConflictError(CONFLICT_MESSAGE);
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
    let item: ServerItem;
    try {
      item = await this.api.updateItem(vaultId, itemId, version, {
        encrypted_payload: encrypted,
        encrypted_revision: revision,
      });
    } catch (err) {
      return this.conflict(err);
    }
    this.applyItemResult(item);
    await this.syncAfterChange();
  }

  async trashItem(vaultId: string, itemId: string): Promise<void> {
    const current = this.item(vaultId, itemId);
    if (!current) throw new UserError("アイテムが見つかりません。");
    let item: ServerItem | undefined;
    try {
      item = await this.api.deleteItem(vaultId, itemId, current.server.version);
    } catch (err) {
      return this.conflict(err);
    }
    if (item) {
      this.applyItemResult(item);
    }
    await this.syncAfterChange();
  }

  async restoreItem(vaultId: string, itemId: string): Promise<void> {
    const current = this.item(vaultId, itemId);
    if (!current) throw new UserError("アイテムが見つかりません。");
    let item: ServerItem;
    try {
      item = await this.api.restoreItem(vaultId, itemId, current.server.version);
    } catch (err) {
      return this.conflict(err);
    }
    this.applyItemResult(item);
    await this.syncAfterChange();
  }

  async purgeItem(vaultId: string, itemId: string): Promise<void> {
    const current = this.item(vaultId, itemId);
    if (!current) throw new UserError("アイテムが見つかりません。");
    try {
      await this.api.deleteItem(vaultId, itemId, current.server.version, true);
    } catch (err) {
      return this.conflict(err);
    }
    this.applyResult(() => this.items.delete(itemKey(vaultId, itemId)));
    await this.syncAfterChange();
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
