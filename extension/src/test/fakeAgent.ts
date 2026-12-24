/**
 * テスト用：Windows の常駐エージェントとホストのふり（ADR 0014 の 6）。
 *
 * `serk-core` の `transfer` と同じ包み方（X25519 + HKDF-SHA256 + XChaCha20-Poly1305）を Node の暗号で行う。
 * Node には XChaCha20 が無いので、HChaCha20 で鍵を導いてから ChaCha20-Poly1305（IETF）で暗号化する。
 * 同じ値になることは `fakeAgent.test.ts` で golden vector と照らして確かめる。
 */
import { createCipheriv, createPrivateKey, createPublicKey, diffieHellman, hkdfSync, randomBytes } from "node:crypto";
import type { AgentPeer, AgentPermission, NativePort } from "../core/agentLink";

const PREFIX = "v3:x25519-xchacha20poly1305:";
const AAD_DOMAIN = new TextEncoder().encode("serk/v3/extension-key-transfer\0");
const HKDF_INFO = new TextEncoder().encode("serk/v3/extension-key-transfer/key");
const PKCS8_X25519 = Buffer.from("302e020100300506032b656e04220420", "hex");
const SPKI_X25519 = Buffer.from("302a300506032b656e032100", "hex");

function rotl(v: number, c: number): number {
  return ((v << c) | (v >>> (32 - c))) >>> 0;
}

function hchacha20(key: Uint8Array, nonce16: Uint8Array): Uint8Array {
  const s = new Uint32Array(16);
  s.set([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
  const k = new DataView(key.buffer, key.byteOffset, 32);
  const n = new DataView(nonce16.buffer, nonce16.byteOffset, 16);
  for (let i = 0; i < 8; i++) s[4 + i] = k.getUint32(i * 4, true);
  for (let i = 0; i < 4; i++) s[12 + i] = n.getUint32(i * 4, true);
  const qr = (a: number, b: number, c: number, d: number) => {
    s[a] = (s[a]! + s[b]!) >>> 0;
    s[d] = rotl(s[d]! ^ s[a]!, 16);
    s[c] = (s[c]! + s[d]!) >>> 0;
    s[b] = rotl(s[b]! ^ s[c]!, 12);
    s[a] = (s[a]! + s[b]!) >>> 0;
    s[d] = rotl(s[d]! ^ s[a]!, 8);
    s[c] = (s[c]! + s[d]!) >>> 0;
    s[b] = rotl(s[b]! ^ s[c]!, 7);
  };
  for (let i = 0; i < 10; i++) {
    qr(0, 4, 8, 12);
    qr(1, 5, 9, 13);
    qr(2, 6, 10, 14);
    qr(3, 7, 11, 15);
    qr(0, 5, 10, 15);
    qr(1, 6, 11, 12);
    qr(2, 7, 8, 13);
    qr(3, 4, 9, 14);
  }
  const out = new Uint8Array(32);
  const o = new DataView(out.buffer);
  [0, 1, 2, 3, 12, 13, 14, 15].forEach((w, i) => o.setUint32(i * 4, s[w]!, true));
  return out;
}

function xchachaSeal(key: Uint8Array, nonce24: Uint8Array, msg: Uint8Array, aad: Uint8Array): Uint8Array {
  const sub = hchacha20(key, nonce24.subarray(0, 16));
  const n12 = new Uint8Array(12);
  n12.set(nonce24.subarray(16), 4);
  const c = createCipheriv("chacha20-poly1305", sub, n12, { authTagLength: 16 });
  c.setAAD(aad, { plaintextLength: msg.length });
  return Buffer.concat([c.update(msg), c.final(), c.getAuthTag()]);
}

function u64(n: number): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
}

const b64url = (b: Uint8Array) => Buffer.from(b).toString("base64url");

export type Binding = { vaultId: string; generation: number; keyEpoch: number; requestNonce: string; origin: string; accountId: string };

/** `serk_core::transfer::wrap_for_recipient_v3_with_ephemeral` と同じ包み方。 */
export function wrapWith(senderSecret: Uint8Array, nonce: Uint8Array, recipient: Uint8Array, key: Uint8Array, b: Binding): string {
  const priv = createPrivateKey({ key: Buffer.concat([PKCS8_X25519, senderSecret]), format: "der", type: "pkcs8" });
  const senderPub = new Uint8Array(createPublicKey(priv).export({ format: "der", type: "spki" }).subarray(-32));
  const pub = createPublicKey({ key: Buffer.concat([SPKI_X25519, recipient]), format: "der", type: "spki" });
  const shared = diffieHellman({ privateKey: priv, publicKey: pub });
  const salt = Buffer.concat([senderPub, recipient]);
  const k = new Uint8Array(hkdfSync("sha256", shared, salt, HKDF_INFO, 32));
  const enc = new TextEncoder();
  const text = (s: string) => {
    const bytes = enc.encode(s);
    return Buffer.concat([u64(bytes.length), bytes]);
  };
  const aad = Buffer.concat([
    AAD_DOMAIN,
    text(b.vaultId),
    u64(b.generation),
    u64(b.keyEpoch),
    text(b.requestNonce),
    text(b.origin),
    text(b.accountId),
    recipient,
    senderPub,
  ]);
  const ct = xchachaSeal(k, nonce, key, aad);
  return `${PREFIX}${b64url(senderPub)}:${b64url(nonce)}:${b64url(ct)}`;
}

export function wrapForRecipient(recipient: Uint8Array, key: Uint8Array, b: Binding): string {
  return wrapWith(randomBytes(32), randomBytes(24), recipient, key, b);
}

export type FakeAgentState = {
  locked: boolean;
  lockEpoch: number;
  unlockGeneration: number | null;
  policyVersion: number;
  extensionVaults: string[];
  /** 解錠セッションの番号。省けば、古いサービスと同じく伝えない。 */
  unlockSession?: string;
};

type UnlockMessage = { id: number; type: "unlock"; recipient: string; request_nonce: string; origin: string; account_id: string; vaults: { vault_id: string; generation: number; key_epoch: number }[] };

/**
 * ホストと常駐エージェントのふり。`connect()` が Port を返し、つないだら状態を送る。
 * `keys` は Vault の ID → 鍵の世代ごとの Vault Key。
 */
export class FakeAgent {
  state: FakeAgentState;
  keys: Map<string, Map<number, Uint8Array>>;
  /** 解錠を断る（承認されなかった）。 */
  deny: { code: string; reason: string | null } | null = null;
  /** 受け取ったメッセージ。 */
  received: Record<string, unknown>[] = [];
  /** つないだ回数。 */
  connects = 0;
  /** 次に包むとき、この鍵を使う（偽の鍵を返すテスト）。 */
  wrongKey: Uint8Array | null = null;
  /** 対応している受け渡しの形。`null` なら、古いサービスと同じく状態に載せない。 */
  transferFormats: number[] | null = [2, 3];
  /** 解錠からロックするまでの時間（秒）。`null` なら、古いサービスと同じく状態に載せない。 */
  unlockTimeoutSecs: number | null = null;
  /** つながらない（ホストが登録されていない）。 */
  unavailable = false;
  /** つながるが状態を送らない（ホストの起動が遅い）。 */
  silent = false;
  /** 真のあいだ、解錠の応答を返さない（承認の画面を出しているあいだ）。`release` で返す。 */
  private held: (() => void)[] | null = null;

  /** 解錠の応答を止める（承認の画面のあいだ）。 */
  hold(): void {
    this.held = [];
  }

  /** 止めていた解錠の応答を返す。 */
  release(): void {
    const h = this.held ?? [];
    this.held = null;
    h.forEach((f) => f());
  }
  private listeners: { message: ((m: unknown) => void)[]; disconnect: (() => void)[] } | null = null;

  /** `extensionVaults` の相手（拡張がログインするサーバとアカウント）。 */
  private readonly peer: () => AgentPeer;
  /** 別の相手への許可。 */
  others: AgentPermission[] = [];
  /** 偽なら、許可の一覧を状態に載せない（一覧を伝えないサービスやホスト）。 */
  sendsPermissions = true;

  /** 相手を付けた許可の一覧。 */
  private permissions(): AgentPermission[] {
    return [...this.state.extensionVaults.map((vaultId) => ({ vaultId, ...this.peer() })), ...this.others];
  }

  constructor(state: FakeAgentState, keys: Record<string, Uint8Array>, peer: () => AgentPeer) {
    this.peer = peer;
    this.state = state;
    this.keys = new Map(Object.entries(keys).map(([id, k]) => [id, new Map([[1, k]])]));
  }

  connect = (): NativePort => {
    this.connects += 1;
    const listeners = { message: [] as ((m: unknown) => void)[], disconnect: [] as (() => void)[] };
    this.listeners = listeners;
    const port: NativePort = {
      postMessage: (m) => {
        if (this.listeners !== listeners) return;
        this.received.push(m as Record<string, unknown>);
        void Promise.resolve().then(() => this.answer(listeners, m as Record<string, unknown>));
      },
      onMessage: (l) => listeners.message.push(l),
      onDisconnect: (l) => listeners.disconnect.push(l),
      disconnect: () => {
        if (this.listeners === listeners) this.listeners = null;
      },
    };
    void Promise.resolve().then(() => {
      if (this.unavailable) {
        this.drop();
        return;
      }
      if (!this.silent) this.emitStatus();
    });
    return port;
  };

  /** 状態を変えて、つないでいれば知らせる。 */
  set(patch: Partial<FakeAgentState>): void {
    this.state = { ...this.state, ...patch };
    this.emitStatus();
  }

  /** ポリシーを変える。本物と同じく、版と解錠の世代が 1 つずつ進む。 */
  setPolicy(extensionVaults: string[]): void {
    const { policyVersion, unlockGeneration } = this.state;
    this.set({ extensionVaults, policyVersion: policyVersion + 1, unlockGeneration: unlockGeneration === null ? null : unlockGeneration + 1 });
  }

  /** ホストが終わった（つなぎが切れた）。 */
  drop(): void {
    const l = this.listeners;
    this.listeners = null;
    l?.disconnect.forEach((f) => f());
  }

  get connected(): boolean {
    return this.listeners !== null;
  }

  /** 今の状態の一部を書き換えた通知を送る（形の合わない通知のテスト）。 */
  emitRaw(fields: Record<string, unknown>): void {
    this.emitStatus(fields);
  }

  private emitStatus(fields: Record<string, unknown> = {}): void {
    const s = this.state;
    this.listeners?.message.forEach((f) =>
      f({
        type: "status",
        locked: s.locked,
        lock_epoch: s.lockEpoch,
        unlock_generation: s.unlockGeneration,
        policy_version: s.policyVersion,
        ...(s.unlockSession !== undefined && { unlock_session: s.locked ? null : s.unlockSession }),
        ...(this.sendsPermissions && {
          extension_permissions: this.permissions().map((p) => ({ vault_id: p.vaultId, origin: p.origin, account_id: p.accountId })),
        }),
        ...(this.transferFormats && { transfer_formats: this.transferFormats }),
        ...(this.unlockTimeoutSecs !== null && { unlock_timeout_secs: this.unlockTimeoutSecs }),
        ...fields,
      }),
    );
  }

  private answer(listeners: NonNullable<FakeAgent["listeners"]>, m: Record<string, unknown>): void {
    if (m.type === "unlock" && this.held) {
      this.held.push(() => this.answer(listeners, m));
      return;
    }
    const reply = (body: Record<string, unknown>) => listeners.message.forEach((f) => f({ type: "result", id: m.id, ...body }));
    if (m.type === "lock") {
      this.state = { ...this.state, locked: true, unlockGeneration: null, lockEpoch: this.state.lockEpoch + 1 };
      reply({ ok: true, result: { locked: true } });
      this.emitStatus();
      return;
    }
    if (m.type !== "unlock") return;
    if (this.deny) {
      reply({ ok: false, error: { code: this.deny.code, message: "", reason: this.deny.reason } });
      return;
    }
    const u = m as unknown as UnlockMessage;
    // 本物と同じく、この相手の拡張に出さない Vault を含む要求は全体を断る
    const permitted = this.permissions().filter((p) => p.origin === u.origin && p.accountId === u.account_id);
    if (u.vaults.some((v) => !permitted.some((p) => p.vaultId === v.vault_id))) {
      reply({ ok: false, error: { code: "denied", message: "", reason: null } });
      return;
    }
    const recipient = new Uint8Array(Buffer.from(u.recipient, "base64"));
    let agentUnlocked = false;
    if (this.state.locked) {
      agentUnlocked = true;
      this.state = { ...this.state, locked: false, unlockGeneration: (this.state.unlockGeneration ?? this.state.lockEpoch) + 100 };
    }
    const vaults = u.vaults.map((v) => {
      const key = this.wrongKey ?? this.keys.get(v.vault_id)?.get(v.key_epoch);
      return {
        ...v,
        transfer_format: 3,
        wrapped:
          key
            ? wrapForRecipient(recipient, key, { vaultId: v.vault_id, generation: v.generation, keyEpoch: v.key_epoch, requestNonce: u.request_nonce, origin: u.origin, accountId: u.account_id })
            : null,
      };
    });
    reply({
      ok: true,
      result: {
        agent_unlocked: agentUnlocked,
        lock_epoch: this.state.lockEpoch,
        unlock_generation: this.state.unlockGeneration,
        policy_version: this.state.policyVersion,
        ...(this.state.unlockSession !== undefined && { unlock_session: this.state.unlockSession }),
        origin: u.origin,
        account_id: u.account_id,
        vaults,
      },
    });
    if (agentUnlocked) this.emitStatus();
  }
}
