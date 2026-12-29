import type { AccountEncryptionKey, CreatorRegistry, CreatorRegistryPin } from "../api/client";
import type { LocalTransferOffer, LocalTransferScope } from "../vault/localTransfer";
import type { PublicVaultRecipient } from "./publicVaultWrap";
/**
 * 鍵束（`Keyring`）を Web Worker の中に置き、画面のスレッドからは呼び出しを送るだけにする。
 *
 * 鍵は Worker の WASM メモリの中にだけあり、JavaScript には出てこない。画面のスレッドに届くのは、
 * 暗号文、復号した平文、Auth Key（サーバへ送る値）だけ。Argon2id の鍵導出も Worker で回るので、
 * ログインとロック解除のあいだ画面が止まらない。
 *
 * Worker を作れない環境（テストの jsdom など）では、同じ処理（`KeyringHost`）を画面のスレッドで動かす。
 * そのときも、やりとりは構造化複製で行い、Worker と同じ形にする。
 */
import { KdfUnavailableError, WasmLoadError } from "./index";
import {
  DERIVE_OPS,
  KeyringHost,
  READY_ID,
  transferables,
  type ItemCiphertext,
  type KeyringRequest,
  type KeyringResponse,
  type MasterKdfArgs,
  type ReencryptRequest,
  type RevisionCiphertext,
} from "./keyringHost";

type Transport = {
  post: (req: KeyringRequest, transfer: Transferable[]) => void;
  onResponse: (handler: (res: KeyringResponse) => void) => void;
  /** Worker が落ちたときに呼ぶ関数を登録する。 */
  onFailure: (handler: (err: Error) => void) => void;
};

/** 同じスレッドで `KeyringHost` を動かす。 */
export function inProcessTransport(host = new KeyringHost()): Transport {
  let handler: (res: KeyringResponse) => void = () => undefined;
  return {
    post: (req, transfer) => {
      const copy = structuredClone(req, { transfer });
      void host.handle(copy).then((res) => {
        handler(structuredClone(res, { transfer: res.ok ? transferables(res.value) : [] }));
      });
    },
    onResponse: (h) => {
      handler = h;
    },
    onFailure: () => undefined,
  };
}

function workerTransport(): Transport | null {
  if (typeof Worker === "undefined") return null;
  let worker: Worker;
  try {
    worker = new Worker(new URL("./keyring.worker.ts", import.meta.url), { type: "module" });
  } catch {
    return null;
  }
  return {
    post: (req, transfer) => worker.postMessage(req, transfer),
    onResponse: (h) => {
      worker.onmessage = (e: MessageEvent<KeyringResponse>) => h(e.data);
    },
    onFailure: (h) => {
      worker.onerror = () => h(new WasmLoadError());
    },
  };
}

export class KeyringClient {
  /** Worker が落ちた。このあとの呼び出しはすぐに失敗させ、`keyringClient()` は作り直す。 */
  broken = false;
  /** Worker が読み込めた（`READY_ID` の応答が届いた）。 */
  private started = false;
  private nextId = 1;
  private pending = new Map<number, { op: string; resolve: (v: unknown) => void; reject: (e: Error) => void }>();
  private readonly transport: Transport;

  constructor(transport: Transport) {
    this.transport = transport;
    transport.onResponse((res) => {
      if (res.id === READY_ID) {
        this.started = true;
        return;
      }
      const p = this.pending.get(res.id);
      if (!p) return;
      this.pending.delete(res.id);
      if (res.ok) p.resolve(res.value);
      else if (res.name === "WasmLoadError") p.reject(new WasmLoadError());
      else if (res.name === "KdfUnavailableError") p.reject(new KdfUnavailableError());
      else p.reject(new Error(res.message));
    });
    transport.onFailure((err) => {
      this.broken = true;
      // 読み込めたあと、鍵導出のあいだに Worker が止まったなら、作業領域を確保できなかったと
      // みなす（ブラウザがメモリ不足で Worker を止めた）。読み込めなかったときは `err` のまま。
      for (const p of this.pending.values()) {
        p.reject(this.started && DERIVE_OPS.has(p.op) ? new KdfUnavailableError() : err);
      }
      this.pending.clear();
    });
  }

  call<T>(op: string, handle: number | undefined, args: unknown[], transfer: Transferable[] = []): Promise<T> {
    if (this.broken) return Promise.reject(new WasmLoadError());
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, { op, resolve: resolve as (v: unknown) => void, reject });
      this.transport.post({ id, op, handle, args }, transfer);
    });
  }

  /**
   * マスターパスワードと Secret Key から鍵束を作る。`password` と `secretKey` のバッファは Worker へ
   * 移すので、呼び出し側からは読めなくなる（Worker が使い終わったらゼロで埋める）。
   */
  async derive(
    password: Uint8Array,
    secretKey: Uint8Array,
    kdf: { memory_kib: number; iterations: number; parallelism: number },
    salt: Uint8Array,
  ): Promise<RemoteKeyring> {
    const handle = await this.call<number>(
      "derive",
      undefined,
      [password, secretKey, kdf.memory_kib, kdf.iterations, kdf.parallelism, salt],
      [password.buffer, secretKey.buffer],
    );
    return new RemoteKeyring(this, handle);
  }

  /** 鍵を何も持たない鍵束を作る（パスキーの PRF で Account Key だけを開く。ADR 0017 の 4）。 */
  async empty(): Promise<RemoteKeyring> {
    return new RemoteKeyring(this, await this.call<number>("empty", undefined, []));
  }

  /**
   * 鍵導出の第 1 段を計算する（ADR 0012）。結果はパスワードを持たず、Worker の中にだけある。
   * `password` と `secretKey` のバッファは Worker へ移す（Worker が使い終わったらゼロで埋める）。
   */
  async deriveFirstStage(
    password: Uint8Array,
    secretKey: Uint8Array,
    kdf: { memory_kib: number; iterations: number; parallelism: number },
    salt: Uint8Array,
  ): Promise<RemoteFirstStage> {
    const handle = await this.call<number>(
      "derive_first_stage",
      undefined,
      [password, secretKey, kdf.memory_kib, kdf.iterations, kdf.parallelism, salt],
      [password.buffer, secretKey.buffer],
    );
    return new RemoteFirstStage(this, handle);
  }

  /**
   * WebUI と Windows サービスのペアリングを始める（#277）。`servicePublic` は URL の `#` の後ろで
   * 受け取ったサービスの公開鍵 B。状態は Worker の中だけに置き、K は JavaScript に返さない。
   */
  async webuiPairing(
    requestId: string, origin: string, accountId: string, servicePublic: Uint8Array, replace: boolean,
  ): Promise<RemoteWebuiPairing> {
    const handle = await this.call<number>(
      "webui_pairing_begin",
      undefined,
      [requestId, origin, accountId, servicePublic, replace],
    );
    return new RemoteWebuiPairing(this, handle);
  }
}

/** `webui_pairing_respond` の結果。K は封じた文字列 (`sealed`) にだけ入る。 */
export type WebuiPairingResponse = {
  browser_public: Uint8Array;
  browser_random: Uint8Array;
  code: string;
  sealed: string;
};

/** Worker の中の、WebUI のペアリングの途中の状態（#277）。 */
export class RemoteWebuiPairing {
  private readonly client: KeyringClient;
  private readonly handle: number;
  private cleared = false;

  constructor(client: KeyringClient, handle: number) {
    this.client = client;
    this.handle = handle;
  }

  /** サービスへ送る C（約束の値）。 */
  commit(): Promise<Uint8Array> {
    if (this.cleared) return Promise.reject(new Error("ペアリングの状態は破棄済みです"));
    return this.client.call<Uint8Array>("webui_pairing_commit", this.handle, []);
  }

  /**
   * サービスの返事を受け、A・rA・6 桁のコードと、K を Account Key で封じた文字列を返す。
   * 状態は使い切る（成否によらず、以後このオブジェクトは使えない）。
   */
  respond(keyring: RemoteKeyring, replyJson: string): Promise<WebuiPairingResponse> {
    if (this.cleared) return Promise.reject(new Error("ペアリングの状態は破棄済みです"));
    this.cleared = true;
    return this.client.call<WebuiPairingResponse>(
      "webui_pairing_respond",
      this.handle,
      [keyring.handleForWorker(), replyJson],
    );
  }

  /** 状態を捨てる（ロック・取りやめ）。返事は待たない。 */
  clear(): void {
    if (this.cleared) return;
    this.cleared = true;
    void this.client.call("webui_pairing_clear", this.handle, []).catch(() => undefined);
  }
}

/** Worker の中の、鍵導出の第 1 段の結果を指す。 */
export class RemoteFirstStage {
  private readonly client: KeyringClient;
  private readonly handle: number;
  private freed = false;

  constructor(client: KeyringClient, handle: number) {
    this.client = client;
    this.handle = handle;
  }

  private call<T>(op: string, args: unknown[] = []): Promise<T> {
    if (this.freed) return Promise.reject(new Error("鍵導出の結果は消去済みです"));
    return this.client.call<T>(op, this.handle, args);
  }

  /** Auth Key を一度だけ取り出す。 */
  takeAuthKey(): Promise<Uint8Array> {
    return this.call("stage_take_auth_key");
  }

  /** 第 2 段のパラメータ（`null` は v1）で鍵束を作る。同じ第 1 段から何度でも作れる。 */
  async keyring(master: MasterKdfArgs): Promise<RemoteKeyring> {
    return new RemoteKeyring(this.client, await this.call<number>("stage_keyring", [master]));
  }

  /** ゼロ化して捨てる。返事は待たない。 */
  free(): void {
    if (this.freed) return;
    this.freed = true;
    void this.client.call("stage_free", this.handle, []).catch(() => undefined);
  }
}

/** Worker の中の鍵束を指す。操作はすべて Worker で順に処理される。 */
export class RemoteKeyring {
  private readonly client: KeyringClient;
  private readonly handle: number;
  private freed = false;

  constructor(client: KeyringClient, handle: number) {
    this.client = client;
    this.handle = handle;
  }

  private call<T>(op: string, args: unknown[] = [], transfer: Transferable[] = []): Promise<T> {
    if (this.freed) return Promise.reject(new Error("鍵束は破棄済みです"));
    return this.client.call<T>(op, this.handle, args, transfer);
  }

  /** 鍵をゼロ化して捨てる。返事は待たない（このあとの操作は Worker で失敗する）。 */
  free(): void {
    if (this.freed) return;
    this.freed = true;
    void this.client.call("free", this.handle, []).catch(() => undefined);
  }

  prepareLocalPairing(origin: string, accountId: string): Promise<{ code: string; sealed: string }> {
    return this.call("prepare_local_pairing", [origin, accountId]);
  }

  checkLocalPairingEnvelope(origin: string, accountId: string, sealed: string): Promise<boolean> {
    return this.call("check_local_pairing_envelope", [origin, accountId, sealed]);
  }

  resumeLocalPairing(origin: string, accountId: string, sealed: string): Promise<string> {
    return this.call("resume_local_pairing", [origin, accountId, sealed]);
  }

  verifyLocalPairing(origin: string, accountId: string, sealed: string, receipt: string): Promise<void> {
    return this.call("verify_local_pairing", [origin, accountId, sealed, receipt]);
  }

  verifyLocalOffer(offer: string, expected: string, sealed: string): Promise<void> {
    return this.call("verify_local_offer", [offer, expected, sealed, Date.now()]);
  }

  sealLocalVault(offer: string, expected: string, sealed: string, wrapped: string): Promise<string> {
    return this.call("seal_local_vault", [offer, expected, sealed, wrapped, Date.now()]);
  }

  /** 公開鍵ラップの Vault の鍵を封じる。一覧の MAC と作成者の署名は、Worker の中で確かめる。 */
  sealLocalCreatedVault(
    offer: string, expected: string, sealed: string, wrapped: string, key: AccountEncryptionKey,
    registry: CreatorRegistry, pin: CreatorRegistryPin,
  ): Promise<string> {
    return this.call("seal_local_created_vault", [offer, expected, sealed, wrapped, key, registry, pin, Date.now()]);
  }

  prepareLocalCreatorRegistry(offer: string, scope: string, pairing: string, registry?: string, pin?: string): Promise<string> {
    return this.call("prepare_local_creator_registry", [offer, scope, pairing, registry, pin, Date.now()]);
  }

  sealLocalCheckpoint(offer: string, expected: string, sealed: string, checkpoint: string): Promise<string> {
    return this.call("seal_local_checkpoint", [offer, expected, sealed, checkpoint, Date.now()]);
  }

  /** Auth Key を一度だけ取り出す。 */
  takeAuthKey(): Promise<Uint8Array> {
    return this.call("take_auth_key");
  }

  /**
   * 開いてある Vault Key を、`target`（第 2 段の切り替えの候補）の Master Key でラップし直す。
   * 候補の Master Key で取り出し、元の鍵と一致することを確かめたものだけを返す。
   */
  rewrapVaults(target: RemoteKeyring, list: { vaultId: string; keyEpoch: number }[]): Promise<string[]> {
    if (list.length === 0) return Promise.resolve([]);
    return this.call("rewrap_vaults", [target.handleForWorker(), list]);
  }

  /**
   * Master Key で包んだ Account Key を開き、鍵束に入れる（鍵の階層の版 2。ADR 0017 の 1）。開けなければ
   * 例外。入れたあとは、Vault Key を Account Key で開き・包む。
   */
  unlockAccountKey(accountKeyId: string, wrapped: string): Promise<void> {
    return this.call("unlock_account_key", [accountKeyId, wrapped]);
  }

  /**
   * PRF の値と Secret Key で、PRF のラップを開いて Account Key を入れる（ADR 0017 の 4・5）。`prf` と
   * `secretKey` のバッファは Worker へ移す（Worker が使い終わったら 0 で埋める）。開けなければ例外
   * （Account Key の ID の無い古い形式のラップも開かない。ADR 0017 の 1）。
   */
  unlockAccountKeyWithPrf(
    prf: Uint8Array,
    secretKey: Uint8Array,
    credentialId: Uint8Array,
    accountKeyId: string,
    wrapped: string,
  ): Promise<void> {
    return this.call(
      "unlock_account_key_with_prf",
      [prf, secretKey, credentialId, accountKeyId, wrapped],
      [prf.buffer, secretKey.buffer],
    );
  }

  /**
   * 開いてある Account Key を、PRF の値と Secret Key から作った PRF Wrap Key で包む（開き直して確かめて
   * ある。ADR 0017 の 2-1）。`prf` と `secretKey` のバッファは Worker へ移す。
   */
  wrapAccountKeyWithPrf(prf: Uint8Array, secretKey: Uint8Array, credentialId: Uint8Array): Promise<string> {
    return this.call("wrap_account_key_with_prf", [prf, secretKey, credentialId], [prf.buffer, secretKey.buffer]);
  }

  unlockAccountKeyWithRecovery(recoveryKey: Uint8Array, secretKey: Uint8Array,
    recoveryKeyId: string, accountKeyId: string, wrapped: string): Promise<void> {
    return this.call("unlock_account_key_with_recovery",
      [recoveryKey, secretKey, recoveryKeyId, accountKeyId, wrapped], [recoveryKey.buffer, secretKey.buffer]);
  }

  wrapAccountKeyWithRecovery(recoveryKey: Uint8Array, secretKey: Uint8Array, recoveryKeyId: string): Promise<string> {
    return this.call("wrap_account_key_with_recovery",
      [recoveryKey, secretKey, recoveryKeyId], [recoveryKey.buffer, secretKey.buffer]);
  }

  /** 開いてある Account Key の ID（版 1 の鍵束では `null`）。 */
  accountKeyId(): Promise<string | null> {
    return this.call("account_key_id");
  }

  /**
   * 開いてある Account Key を、`target`（第 2 段の切り替えの候補）の Master Key で包む。候補の
   * Master Key で開き直し、元の鍵と一致することを確かめたものだけを返す。
   */
  wrapAccountKeyFor(target: RemoteKeyring): Promise<string> {
    return this.call("wrap_account_key_for", [target.handleForWorker()]);
  }

  /** `source` の Master Key をこの鍵束に移す（`source` は Worker で捨てる）。Vault Key はそのまま。 */
  async adoptMaster(source: RemoteKeyring): Promise<void> {
    const handle = source.handleForWorker();
    source.freed = true;
    try {
      await this.call("adopt_master", [handle]);
    } catch (err) {
      // 移せなかった鍵束は Worker に残っているので捨てる。
      void this.client.call("free", handle, []).catch(() => undefined);
      throw err;
    }
  }

  /**
   * `source` の Master Key を、Master Key を持たない鍵束（パスキーの PRF で開いた鍵束）に移す。`wrapped`（サーバの
   * 今の `wrapped_account_key`）をその Master Key で開いて、鍵束の Account Key と同じときだけ移す。違えば例外。
   * `source` は成功しても失敗しても Worker で捨てる。
   */
  async adoptMasterVerified(source: RemoteKeyring, wrapped: string): Promise<void> {
    const handle = source.handleForWorker();
    source.freed = true;
    try {
      await this.call("adopt_master_verified", [handle, wrapped]);
    } catch (err) {
      void this.client.call("free", handle, []).catch(() => undefined);
      throw err;
    }
  }

  /** Worker の中の鍵束の番号（同じ Worker の別の鍵束の操作に渡す）。 */
  handleForWorker(): number {
    if (this.freed) throw new Error("鍵束は破棄済みです");
    return this.handle;
  }

  /**
   * ラップ済みの Vault Key を取り出し直す（前の鍵は捨てる）。開けなければ `false`。`accountKeyId` は
   * その Vault の Vault Key をラップした Account Key の ID（サーバの `account_key_id`。版 1 と古いサーバは
   * `null`）。作り直しのあいだは、これで今か保留の Account Key を選ぶ（ADR 0019 の 5）。
   */
  openVault(
    vaultId: string, keyEpoch: number, wrappedKey: string, accountKeyId: string | null = null,
  ): Promise<boolean> {
    return this.call("open_vault", [vaultId, keyEpoch, wrappedKey, accountKeyId]);
  }

  createAccountEncryptionKey(accountId: string, accountKeyId: string, generation: number, next = false): Promise<AccountEncryptionKey> {
    return this.call("create_account_encryption_key", [accountId, accountKeyId, generation, next]);
  }

  initializeNextCreatorRegistry(accountId: string, next: string): Promise<string> {
    return this.call("initialize_next_creator_registry", [accountId, next]);
  }

  verifyAccountEncryptionKey(accountId: string, key: AccountEncryptionKey): Promise<boolean> {
    return this.call("verify_account_encryption_key", [accountId, key]);
  }

  verifyCreatorRegistry(accountId: string, registry: CreatorRegistry, pin: CreatorRegistryPin): Promise<string | null> {
    return this.call("verify_creator_registry", [accountId, registry, pin]);
  }

  /** 署名鍵 ID ごとの状態を、検証済みの一覧と確認値から返す（ADR 0020）。 */
  sealLocalCreatorKeyStates(
    offer: LocalTransferOffer, expected: LocalTransferScope, sealed: string,
    registry: CreatorRegistry, pin: CreatorRegistryPin,
  ): Promise<string> {
    return this.call("seal_local_creator_key_states", [
      JSON.stringify(offer), JSON.stringify(expected), sealed, registry, pin, Date.now(),
    ]);
  }

  /** 受取先の登録と、署名鍵 ID ごとの状態を一緒に返す（ADR 0020）。 */
  sealLocalCreatorRegistrationKeyStates(
    offer: LocalTransferOffer, expected: LocalTransferScope, sealed: string,
    setup: unknown, registry: CreatorRegistry, pin: CreatorRegistryPin,
  ): Promise<string> {
    return this.call("seal_local_creator_registration_key_states", [
      JSON.stringify(offer), JSON.stringify(expected), sealed, setup, registry, pin, Date.now(),
    ]);
  }

  /** 前に確かめた一覧の写しで失効しているのに、`registry` で失効になっていない署名鍵の ID（#401）。 */
  lostCreatorRevocations(accountId: string, copy: CreatorRegistry, registry: CreatorRegistry): Promise<string[]> {
    return this.call("lost_creator_revocations", [accountId, copy, registry]);
  }

  /** 確認済みの版と比べずに、一覧の MAC だけを確かめて確認値を返す（サーバの復元の確認だけで使う）。 */
  confirmCreatorRegistry(accountId: string, registry: CreatorRegistry): Promise<string | null> {
    return this.call("confirm_creator_registry", [accountId, registry]);
  }

  openPublicVault(
    vaultId: string, epoch: number, wrapped: string, recipient: PublicVaultRecipient,
    registry: CreatorRegistry, pin: CreatorRegistryPin,
  ): Promise<string | null> {
    return this.call("open_public_vault", [vaultId, epoch, wrapped, recipient, registry, pin]);
  }

  // ---- 版 2 への切り替え（ADR 0017 の 1） ----

  /**
   * 新しい Account Key を作って保留に置き、その ID を返す。確定するまで鍵束は版 1 のまま。サーバが
   * 確定したら `commitAccountKey`、断られたら `discardAccountKey`。
   */
  createAccountKey(): Promise<string> {
    return this.call("create_account_key");
  }

  /** 切り替えの保留の Account Key の ID（無ければ `null`）。 */
  pendingAccountKeyId(): Promise<string | null> {
    return this.call("pending_account_key_id");
  }

  /**
   * 保留の Account Key を、`target`（第 2 段の候補。`null` なら今の鍵束）の Master Key で包む。包んだものを
   * 開き直して確かめてから返す。
   */
  wrapPendingAccountKeyFor(target: RemoteKeyring | null): Promise<string> {
    return this.call("wrap_pending_account_key_for", [target === null ? null : target.handleForWorker()]);
  }

  /** 開いてある Vault Key を、保留の Account Key でラップし直す（取り出して確かめてから返す）。 */
  rewrapVaultsWithPendingAccountKey(list: { vaultId: string; keyEpoch: number }[]): Promise<string[]> {
    if (list.length === 0) return Promise.resolve([]);
    return this.call("rewrap_vaults_with_pending_account_key", [list]);
  }

  commitAccountKey(accountKeyId: string): Promise<void> {
    return this.call("commit_account_key", [accountKeyId]);
  }

  discardAccountKey(): Promise<void> {
    return this.call("discard_account_key");
  }

  // ---- Account Key の作り直し（ADR 0019） ----

  /** 作り直しの保留の Account Key の ID（無ければ `null`）。 */
  nextAccountKeyId(): Promise<string | null> {
    return this.call("next_account_key_id");
  }

  /** 作り直しの新しい Account Key を作って保留に置き、その ID を返す。 */
  createNextAccountKey(): Promise<string> {
    return this.call("create_next_account_key");
  }

  /** 作り直しの保留の Account Key を、今の Master Key で包む（開き直して確かめてから返す）。 */
  wrapNextAccountKey(): Promise<string> {
    return this.call("wrap_next_account_key");
  }

  /** Master Key で包んだ作り直しの保留の Account Key を開いて鍵束に入れる。開けなければ例外。 */
  unlockNextAccountKey(accountKeyId: string, wrapped: string): Promise<void> {
    return this.call("unlock_next_account_key", [accountKeyId, wrapped]);
  }

  /**
   * 作り直しの確定を受け付ける。`wrapped`（サーバの今の `wrapped_account_key`）を今の Master Key で開き、
   * 保留の鍵と同じときだけ、保留を今の Account Key に移す。違えば例外。
   */
  commitNextAccountKey(accountKeyId: string, wrapped: string): Promise<void> {
    return this.call("commit_next_account_key", [accountKeyId, wrapped]);
  }

  /** 作り直しの保留の Account Key を捨てる（取りやめた・始めるのを断られた）。 */
  discardNextAccountKey(): Promise<void> {
    return this.call("discard_next_account_key");
  }

  /**
   * ローテーションの新しい鍵を作り、`keyEpoch` でラップしたものを返す。新しい鍵は `handle`
   * （ローテーションごとに別の値）で持つ。
   */
  beginRotation(handle: string, vaultId: string, keyEpoch: number): Promise<WrappedVaultKey> {
    return this.call("begin_rotation", [handle, vaultId, keyEpoch]);
  }

  /** 途中で止まったローテーションの新しい鍵を取り出し、`handle` で持つ。 */
  resumeRotation(handle: string, vaultId: string, keyEpoch: number, wrappedKey: string): Promise<void> {
    return this.call("resume_rotation", [handle, vaultId, keyEpoch, wrappedKey]);
  }

  forgetRotation(handle: string): Promise<void> {
    return this.call("forget_rotation", [handle]);
  }

  /** 切り替えの応答のラップ済み鍵が、このローテーションの Vault・鍵の世代・新しい鍵か。 */
  rotationMatches(handle: string, vaultId: string, keyEpoch: number, wrappedKey: string): Promise<boolean> {
    return this.call("rotation_matches", [handle, vaultId, keyEpoch, wrappedKey]);
  }

  reencryptVaultMetadata(handle: string, envelope: string): Promise<string> {
    return this.call("reencrypt_vault_metadata", [handle, envelope]);
  }

  /** 今の鍵で復号して新しい鍵で暗号化し直す（平文は Worker の外に出さない）。 */
  reencryptItems(handle: string, list: ReencryptRequest[]): Promise<string[]> {
    if (list.length === 0) return Promise.resolve([]);
    return this.call("reencrypt_items", [handle, list]);
  }

  /** 今の Vault Key だけを捨てる。ローテーション中の新しい鍵は残す（切り替えの応答の確かめに要る）。 */
  closeVault(vaultId: string): Promise<void> {
    return this.call("close_vault", [vaultId]);
  }

  /** Vault Key と、その Vault のローテーション中の鍵を捨てる（Vault が削除されたとき）。 */
  forgetVault(vaultId: string): Promise<void> {
    return this.call("forget_vault", [vaultId]);
  }

  /** 新しい Vault Key を作ってラップする。包んだ Account Key の ID も返す（版 1 は `null`）。 */
  createVaultKey(vaultId: string): Promise<WrappedVaultKey> {
    return this.call("create_vault_key", [vaultId]);
  }

  /** `json` のバッファは Worker へ移す。 */
  encryptVaultMetadata(vaultId: string, json: Uint8Array): Promise<string> {
    return this.call("encrypt_vault_metadata", [vaultId, json], [json.buffer]);
  }

  decryptVaultMetadata(vaultId: string, envelope: string): Promise<Uint8Array> {
    return this.call("decrypt_vault_metadata", [vaultId, envelope]);
  }

  /**
   * `revision` は保存したあとの版番号（作成なら 1、更新なら更新前の `revision` + 1）。
   * `json` のバッファは Worker へ移す。
   */
  encryptItem(vaultId: string, itemId: string, revision: number, json: Uint8Array): Promise<string> {
    return this.call("encrypt_item", [vaultId, itemId, revision, json], [json.buffer]);
  }

  /** `json` のバッファは Worker へ移す。 */
  encryptItemRevision(vaultId: string, itemId: string, revision: number, json: Uint8Array): Promise<string> {
    return this.call("encrypt_item_revision", [vaultId, itemId, revision, json], [json.buffer]);
  }

  /** まとめて復号する（版番号はサーバの `revision`）。復号できないものは `null`。 */
  decryptItems(list: ItemCiphertext[]): Promise<(Uint8Array | null)[]> {
    if (list.length === 0) return Promise.resolve([]);
    return this.call("decrypt_items", [list]);
  }

  decryptItemRevisions(vaultId: string, itemId: string, list: RevisionCiphertext[]): Promise<(Uint8Array | null)[]> {
    if (list.length === 0) return Promise.resolve([]);
    return this.call("decrypt_item_revisions", [vaultId, itemId, list]);
  }
}

/**
 * ラップした Vault Key と、包んだ Account Key の ID（Master Key で包んだら `null`）。要求に付ける
 * `account_key_id` は、この ID にそろえる（ラップに使った鍵と送る ID を食い違わせない）。
 */
export type WrappedVaultKey = { wrapped: string; accountKeyId: string | null };

let shared: KeyringClient | null = null;

/** テストだけで使う。次の `keyringClient()` で Worker を作り直す。 */
export function resetKeyringClientForTests(): void {
  shared = null;
}

/** 画面全体で 1 つの Worker を使う。 */
export function keyringClient(): KeyringClient {
  if (!shared || shared.broken) shared = new KeyringClient(workerTransport() ?? inProcessTransport());
  return shared;
}
