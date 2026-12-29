/**
 * Windows の常駐エージェントとのつなぎ（ネイティブメッセージング。ADR 0014 の 6）。
 *
 * `chrome.runtime.connectNative("serk.agent")` でホスト（`serk-native-host.exe`）を起動し、Port を開いたままにする
 * （Chrome は、ネイティブメッセージングの Port を開いている service worker を止めない）。
 *
 * - ホストは、常駐エージェントの状態（ロックしているか・ロックと解錠の世代・ポリシーの版・拡張に出す Vault）が
 *   変わるたびに `status` を送ってくる。最初の `status` が届いたら、つながったとみなす
 * - 拡張から送るのは、解錠（受取先の公開鍵・要求のノンス・Vault の一覧・サーバの origin とアカウント ID）とロックだけ。マスターパスワード・
 *   Secret Key・鍵・アイテムの値は送らない
 * - 届いたメッセージの形を確かめ、合わないものは捨てる（ホストは同じユーザーのコードに差し替えられうる）
 */

import { checkpointBeginMessage } from "./checkpointTransfer";

/** ホストの名前（`installer/native-messaging/serk-native-host.json` の `name`）。 */
export const NATIVE_HOST = "serk.agent";
/** つないでから最初の状態を待つ時間。 */
export const OPEN_TIMEOUT_MS = 3000;
/** 解錠の応答を待つ時間（承認の画面と Windows Hello のあいだを含む。承認の要求の期限 120 秒に余裕を足す）。 */
export const UNLOCK_TIMEOUT_MS = 180 * 1000;
/** ロックの応答を待つ時間。 */
const LOCK_TIMEOUT_MS = 10 * 1000;
/** チェックポイントの登録の要求を始める応答を待つ時間。 */
const CHECKPOINT_BEGIN_TIMEOUT_MS = 10 * 1000;

/** `chrome.runtime.Port` のうち、使うところ（テストでは差し替える）。 */
export type NativePort = {
  postMessage(message: unknown): void;
  onMessage(listener: (message: unknown) => void): void;
  onDisconnect(listener: () => void): void;
  disconnect(): void;
};

/** 拡張に出す許可の 1 件（ADR 0014 の 9-3、#368）。 */
export type AgentPermission = AgentPeer & { vaultId: string };

/** 解錠からロックするまでの時間を伝えない、古い常駐サービスの既定（秒）。 */
export const DEFAULT_UNLOCK_TIMEOUT_SECS = 15 * 60;

export type AgentStatus = {
  locked: boolean;
  lockEpoch: number;
  unlockGeneration: number | null;
  /** 解錠セッションの番号。ポリシーの変更では変わらない。ロック中と、古い常駐サービスかホストでは `null`。 */
  unlockSession: string | null;
  policyVersion: number;
  /** 拡張に出す Vault と、その相手（サーバとアカウント）。別の相手の分も入る。 */
  permissions: AgentPermission[];
  /** 常駐サービスが対応している受け渡しの形（ADR 0014 の 9-2）。古いサービスは省くので、無ければ形 1 だけ（鍵を求めない）。 */
  transferFormats: number[];
  /** 解錠からロックするまでの時間（秒）。 */
  unlockTimeoutSecs: number;
};

/** 1 つのサーバとアカウントから見た状態。`extensionVaults` は、その相手に許可した Vault の ID。 */
export type AccountAgentStatus = AgentStatus & { extensionVaults: string[] };

/**
 * 許可の一覧を、1 つのサーバとアカウントの分に絞る。ログインの前はアカウント ID が分からないので、`null` なら
 * サーバだけで絞る（鍵を渡すかは、常駐サービスがアカウント ID まで比べて決める）。
 */
export function statusFor(status: AgentStatus, origin: string | null, accountId: string | null): AccountAgentStatus {
  const own = status.permissions.filter((p) => p.origin === origin && (accountId === null || p.accountId === accountId));
  return { ...status, extensionVaults: [...new Set(own.map((p) => p.vaultId))] };
}

/** 鍵を使う相手（ログイン中のアカウントのサーバの origin と、アカウントの ID。#368）。 */
export type AgentPeer = { origin: string; accountId: string };

export type AgentVaultRef = { vaultId: string; generation: number; keyEpoch: number };

/** 形 2 で受け取った Vault のメタデータ（ADR 0014 の 9-2。開く前にサーバの値と照合する）。 */
export type AgentV2Meta = {
  origin: string;
  accountId: string;
  accountKeyId: string;
  recipientKeyId: string;
  recipientKeyEpoch: number;
  signingKeyId: string;
  wrappedKeySha256: string;
  registryVersion: number;
  registryDigest: string;
};

export type AgentVaultResult = AgentVaultRef & { wrapped: string | null; transferFormat: 2 | 3; v2?: AgentV2Meta };

export type AgentUnlockResult = {
  agentUnlocked: boolean;
  lockEpoch: number;
  unlockGeneration: number;
  unlockSession: string | null;
  policyVersion: number;
  vaults: AgentVaultResult[];
};

/** 常駐エージェント（またはホスト）が断った。`code` はエージェントのエラーの種別、`reason` は拒否の理由。 */
export class AgentError extends Error {
  readonly code: string;
  readonly reason: string | null;
  constructor(code: string, message: string, reason: string | null = null) {
    super(message);
    this.name = "AgentError";
    this.code = code;
    this.reason = reason;
  }
}

type Pending = { resolve(v: unknown): void; reject(e: unknown): void; timer: ReturnType<typeof setTimeout> };

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function isCount(v: unknown): v is number {
  return Number.isSafeInteger(v) && (v as number) >= 0;
}

/** 解錠セッションの番号を読む。無いか、形が違えば `null`（ポリシーが変わったときにロックする）。 */
function parseSession(v: unknown): string | null {
  return typeof v === "string" && v.length > 0 && v.length <= 128 ? v : null;
}

function parsePermission(v: unknown): AgentPermission | null {
  if (!isObject(v)) return null;
  const { vault_id: vaultId, origin, account_id: accountId } = v;
  if (typeof vaultId !== "string" || typeof origin !== "string" || typeof accountId !== "string") return null;
  return { vaultId, origin, accountId };
}

/**
 * 状態の知らせを読む。項目が無いだけの古いサービスは既定の値で読み、あるのに形が違えば `null`。
 * 拡張に出す Vault と相手の組の一覧が無いか、形が違えば `"outdated"`（相手の分からない一覧は使わない）。
 */
export function parseStatus(m: Record<string, unknown>): AgentStatus | "outdated" | null {
  const { locked, lock_epoch, unlock_generation, policy_version, extension_permissions, transfer_formats, unlock_timeout_secs, unlock_session } = m;
  if (typeof locked !== "boolean" || !isCount(lock_epoch) || !isCount(policy_version)) return null;
  if (unlock_generation !== null && !isCount(unlock_generation)) return null;
  if (locked !== (unlock_generation === null)) return null;
  const permissions = Array.isArray(extension_permissions) ? extension_permissions.map(parsePermission) : [null];
  if (!permissions.every((p) => p !== null)) return "outdated";
  // 対応している受け渡しの形（ADR 0014 の 9-2）。古いサービスは省くので、無ければ形 1 だけとみなす
  let transferFormats: number[] = [1];
  if (transfer_formats !== undefined) {
    if (!Array.isArray(transfer_formats) || !transfer_formats.every((v) => isCount(v) && v >= 1)) return null;
    transferFormats = [...transfer_formats];
  }
  if (unlock_timeout_secs !== undefined && (!isCount(unlock_timeout_secs) || unlock_timeout_secs === 0)) return null;
  return {
    locked,
    lockEpoch: lock_epoch,
    unlockGeneration: unlock_generation,
    unlockSession: parseSession(unlock_session),
    policyVersion: policy_version,
    permissions,
    transferFormats,
    unlockTimeoutSecs: unlock_timeout_secs ?? DEFAULT_UNLOCK_TIMEOUT_SECS,
  };
}

/** 常駐サービスが形 2 の受け渡しに対応しているか（ADR 0014 の 9-2 の「版の組み合わせ」）。 */
export function supportsTransferV2(status: Pick<AgentStatus, "transferFormats">): boolean {
  return status.transferFormats.includes(2);
}

/**
 * 常駐サービスが、origin とアカウント ID を結び付けて渡す形 3 に対応しているか（ADR 0014 の 9-2、#368）。
 * 対応していなければ、どの Vault の鍵も求めない。
 */
export function supportsScopedTransfer(status: Pick<AgentStatus, "transferFormats">): boolean {
  return status.transferFormats.includes(3);
}

/** 形 2 の応答の Vault 1 つから、照合用のメタデータを読む（ADR 0014 の 9-2）。 */
function parseV2Meta(v: Record<string, unknown>): AgentV2Meta | null {
  const { origin, account_id, account_key_id, recipient_key_id, recipient_key_epoch, signing_key_id, wrapped_key_sha256, registry_version, registry_digest } = v;
  if (typeof origin !== "string" || typeof account_id !== "string" || typeof account_key_id !== "string") return null;
  if (typeof recipient_key_id !== "string" || !isCount(recipient_key_epoch) || typeof signing_key_id !== "string") return null;
  if (typeof wrapped_key_sha256 !== "string" || !isCount(registry_version) || typeof registry_digest !== "string") return null;
  return {
    origin,
    accountId: account_id,
    accountKeyId: account_key_id,
    recipientKeyId: recipient_key_id,
    recipientKeyEpoch: recipient_key_epoch,
    signingKeyId: signing_key_id,
    wrappedKeySha256: wrapped_key_sha256,
    registryVersion: registry_version,
    registryDigest: registry_digest,
  };
}

export function parseUnlockResult(r: unknown, asked: AgentVaultRef[], peer: AgentPeer, v2VaultIds: string[] = []): AgentUnlockResult | null {
  if (!isObject(r)) return null;
  // 送った相手と違う応答は使わない（#368）。包んだ鍵の AAD にも、応答の値ではなくこちらの値を入れる
  if (r.origin !== peer.origin || r.account_id !== peer.accountId) return null;
  const { agent_unlocked, lock_epoch, unlock_generation, policy_version, vaults } = r;
  if (typeof agent_unlocked !== "boolean" || !isCount(lock_epoch) || !isCount(unlock_generation) || !isCount(policy_version)) {
    return null;
  }
  // 求めた Vault と同じ順・同じ値で返ってくること（別の Vault・世代の鍵を取り違えない）
  if (!Array.isArray(vaults) || vaults.length !== asked.length) return null;
  const wantV2 = new Set(v2VaultIds);
  const out: AgentVaultResult[] = [];
  for (const [i, v] of vaults.entries()) {
    const a = asked[i]!;
    if (!isObject(v) || v.vault_id !== a.vaultId || v.generation !== a.generation || v.key_epoch !== a.keyEpoch) return null;
    if (v.wrapped !== null && typeof v.wrapped !== "string") return null;
    // 求めた形と違う形の応答は、改ざんか取り違えとみなし、開かずに応答ごと捨てる（ADR 0014 の 9-5 #18）
    const transferFormat = wantV2.has(a.vaultId) ? 2 : 3;
    if (v.transfer_format !== transferFormat) return null;
    let v2: AgentV2Meta | undefined;
    if (v.wrapped !== null && transferFormat === 2) {
      const meta = parseV2Meta(v);
      // 形 2 なのにメタデータが欠けている・型が違う応答は使わない
      if (!meta) return null;
      v2 = meta;
    }
    out.push({ ...a, wrapped: v.wrapped, transferFormat, ...(v2 ? { v2 } : {}) });
  }
  return { agentUnlocked: agent_unlocked, lockEpoch: lock_epoch, unlockGeneration: unlock_generation, unlockSession: parseSession(r.unlock_session), policyVersion: policy_version, vaults: out };
}

export type AgentLinkHandlers = {
  /** 状態が届いた（変わったときだけ届く）。 */
  onStatus(status: AgentStatus): void;
  /** つなぎが切れた（ホストが終わった、つなげなかった）。 */
  onDisconnect(): void;
};

export class AgentLink {
  private readonly connect: () => NativePort;
  private readonly handlers: AgentLinkHandlers;
  private port: NativePort | null = null;
  private opening: Promise<AgentStatus | null> | null = null;
  private pending = new Map<number, Pending>();
  private nextId = 0;
  /** 最後に届いた状態。つながっていなければ `null`。 */
  status: AgentStatus | null = null;
  /** 最後の `open` が、切れたのではなく時間切れで終わった（ホストはあるが応答が遅い）。 */
  timedOut = false;
  /** 最後につないだ常駐エージェントかホストの状態を読めない（許可の相手を伝えない、形が違う）ので切った。更新が要る。 */
  outdated = false;

  constructor(connect: () => NativePort, handlers: AgentLinkHandlers) {
    this.connect = connect;
    this.handlers = handlers;
  }

  get connected(): boolean {
    return this.port !== null && this.status !== null;
  }

  /** つなぐ（つないでいなければ）。最初の状態が届けばそれを、つなげなければ `null` を返す。 */
  open(timeoutMs = OPEN_TIMEOUT_MS): Promise<AgentStatus | null> {
    if (this.port && this.status) return Promise.resolve(this.status);
    if (this.opening) return this.opening;
    let port: NativePort;
    try {
      port = this.connect();
    } catch {
      return Promise.resolve(null);
    }
    this.port = port;
    this.timedOut = false;
    this.outdated = false;
    const opening = new Promise<AgentStatus | null>((resolve) => {
      const timer = setTimeout(() => {
        if (this.port === port && !this.status) {
          this.timedOut = true;
          this.drop(port);
          // 遅れて起きたホストを残さない（開いた Port は service worker を止めさせない）
          try {
            port.disconnect();
          } catch {
            // 既に切れている
          }
        }
        resolve(this.port === port ? this.status : null);
      }, timeoutMs);
      port.onMessage((m) => {
        if (this.port !== port) return;
        this.receive(m);
        if (this.status || this.outdated) {
          clearTimeout(timer);
          resolve(this.status);
        }
      });
      port.onDisconnect(() => {
        clearTimeout(timer);
        if (this.port === port) this.drop(port);
        resolve(null);
      });
    }).finally(() => {
      if (this.opening === opening) this.opening = null;
    });
    this.opening = opening;
    return opening;
  }

  /** 拡張に出す Vault の鍵を求める。承認の画面と Windows Hello が出る。`v2VaultIds` の Vault は形 2、ほかは形 3 で求める（ADR 0014 の 9-2）。 */
  async unlock(recipient: Uint8Array, requestNonce: string, peer: AgentPeer, vaults: AgentVaultRef[], v2VaultIds?: string[]): Promise<AgentUnlockResult> {
    const message: Record<string, unknown> = {
      type: "unlock",
      recipient: btoa(String.fromCharCode(...recipient)),
      request_nonce: requestNonce,
      origin: peer.origin,
      account_id: peer.accountId,
      vaults: vaults.map((v) => ({ vault_id: v.vaultId, generation: v.generation, key_epoch: v.keyEpoch })),
    };
    // 形 2 で求める Vault があるときだけ載せる（ADR 0014 の 9-2）
    if (v2VaultIds && v2VaultIds.length > 0) message.v2_vault_ids = [...v2VaultIds];
    const result = await this.request(message, UNLOCK_TIMEOUT_MS);
    const parsed = parseUnlockResult(result, vaults, peer, v2VaultIds);
    if (!parsed) throw new AgentError("internal", "Windows サービスの応答の形が違います。");
    return parsed;
  }

  /** 署名鍵のチェックポイントの登録の要求を始め、WebUI の登録画面の URL を返す（ADR 0020）。 */
  async checkpointBegin(origin: string, accountId: string, accountKeyId: string): Promise<{ page: string }> {
    const result = await this.request(
      checkpointBeginMessage(origin, accountId, accountKeyId),
      CHECKPOINT_BEGIN_TIMEOUT_MS,
    );
    const page = (result as { page?: unknown } | null)?.page;
    const prefix = `${origin}/setup/creator-checkpoint#request=`;
    if (typeof page !== "string" || !page.startsWith(prefix) || !/^[A-Za-z0-9_-]{22}$/.test(page.slice(prefix.length))) {
      throw new AgentError("internal", "Windows サービスの応答の形が違います。");
    }
    return { page };
  }

  /** 常駐エージェントをロックする。届かなくてもよい（拡張は先にロックしている）。 */
  async lock(): Promise<void> {
    if (!this.connected) return;
    await this.request({ type: "lock" }, LOCK_TIMEOUT_MS).catch(() => undefined);
  }

  /** つなぎを閉じる。`notify` なら `onDisconnect` を呼ぶ。 */
  close(notify = false): void {
    // 閉じたあとの `open` に、閉じたつなぎの待ちを返さない
    this.opening = null;
    if (this.port) {
      const port = this.port;
      this.drop(port, notify);
      try {
        port.disconnect();
      } catch {
        // 既に切れている
      }
    }
  }

  private request(message: Record<string, unknown>, timeoutMs: number): Promise<unknown> {
    const port = this.port;
    if (!port || !this.status) return Promise.reject(new AgentError("disconnected", "Windows サービスに接続していません。"));
    const id = ++this.nextId;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new AgentError("timeout", "Windows サービスが応答しません。"));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      try {
        // 要求の組み立て側が固定の `id` を持っていても、この要求の番号で応答を受け取る
        port.postMessage({ ...message, id });
      } catch {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(new AgentError("disconnected", "Windows サービスに接続していません。"));
      }
    });
  }

  private receive(m: unknown): void {
    if (!isObject(m)) return;
    if (m.type === "status") {
      const status = parseStatus(m);
      // 読めない通知はロックの知らせかもしれない。無視せず、つなぎを切ってロックさせる（#420）
      if (status === null || status === "outdated") {
        this.outdated = true;
        this.close(true);
        return;
      }
      this.status = status;
      this.handlers.onStatus(status);
      return;
    }
    if (m.type !== "result" || !isCount(m.id)) return;
    const p = this.pending.get(m.id);
    if (!p) return;
    this.pending.delete(m.id);
    clearTimeout(p.timer);
    if (m.ok === true) {
      p.resolve(m.result);
      return;
    }
    const e = isObject(m.error) ? m.error : {};
    p.reject(
      new AgentError(
        typeof e.code === "string" ? e.code : "internal",
        typeof e.message === "string" ? e.message : "",
        typeof e.reason === "string" ? e.reason : null,
      ),
    );
  }

  /** つなぎを捨て、待っている要求を断る。`notify` なら `onDisconnect` を呼ぶ。 */
  private drop(port: NativePort, notify = true): void {
    if (this.port !== port) return;
    const wasConnected = this.status !== null;
    this.port = null;
    this.status = null;
    for (const p of this.pending.values()) {
      clearTimeout(p.timer);
      p.reject(new AgentError("disconnected", "Windows サービスとの接続が切れました。"));
    }
    this.pending.clear();
    if (notify && wasConnected) this.handlers.onDisconnect();
  }
}
