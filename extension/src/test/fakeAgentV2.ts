/**
 * テスト用：形 2（ADR 0014 の 9-2）に対応した常駐サービスとホストのふり。
 */
import { createCipheriv, createHash, createPrivateKey, createPublicKey, diffieHellman, hkdfSync, randomBytes } from "node:crypto";
import { fromBase64Url, toBase64Url } from "@web/lib/encoding";
import type { FakeServer } from "@web/test/fakeServer";
import type { AgentV2Meta } from "../core/agentLink";
import type { Platform } from "../core/controller";
import type { FakeAgent } from "./fakeAgent";

/** 応答の値の元にするサーバの状態。 */
type V2Source = { server: FakeServer; baseUrl: string; email: string };

export type FakeAgentV2 = FakeAgent & {
  tamper: keyof AgentV2Meta | null;
  /** 形 2 の応答の項目は正しく返し、包みだけを `null` にする（記録が無い状態のふり）。 */
  missingV2?: boolean;
};

// ---- 形 2（ADR 0014 の 9-2）の包みをテストで作る ----
//
// `serk-core` の `transfer::wrap_for_recipient_v2` と同じ手順（X25519 + HKDF-SHA256 + XChaCha20-Poly1305）。
// Node には XChaCha20 が無いので、HChaCha20 で鍵を導いてから ChaCha20-Poly1305（IETF）で暗号化する
// （`fakeAgent.ts` の形 3 と同じ）。

const PREFIX_V2 = "v2:x25519-xchacha20poly1305:";
const AAD_DOMAIN_V2 = new TextEncoder().encode("serk/v2/extension-key-transfer\0");
const HKDF_INFO_V2 = new TextEncoder().encode("serk/v2/extension-key-transfer/key");
const PKCS8_X25519 = Buffer.from("302e020100300506032b656e04220420", "hex");
const SPKI_X25519 = Buffer.from("302a300506032b656e032100", "hex");

function be64(n: number): Buffer {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n));
  return b;
}

function lengthPrefixed(s: string): Buffer {
  const bytes = Buffer.from(s);
  return Buffer.concat([be64(bytes.length), bytes]);
}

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

function sealXChaCha(key: Uint8Array, nonce24: Uint8Array, msg: Uint8Array, aad: Uint8Array): Uint8Array {
  const sub = hchacha20(key, nonce24.subarray(0, 16));
  const n12 = new Uint8Array(12);
  n12.set(nonce24.subarray(16), 4);
  const c = createCipheriv("chacha20-poly1305", sub, n12, { authTagLength: 16 });
  c.setAAD(aad, { plaintextLength: msg.length });
  return Buffer.concat([c.update(msg), c.final(), c.getAuthTag()]);
}

type V2Binding = {
  vaultId: string;
  generation: number;
  keyEpoch: number;
  requestNonce: string;
  origin: string;
  accountId: string;
  accountKeyId: string;
  recipientKeyId: string;
  recipientKeyEpoch: number;
  signingKeyId: string;
  wrappedKeySha256: Uint8Array;
  registryVersion: number;
  registryDigest: Uint8Array;
};

function wrapV2(recipient: Uint8Array, key: Uint8Array, b: V2Binding): string {
  const priv = createPrivateKey({ key: Buffer.concat([PKCS8_X25519, randomBytes(32)]), format: "der", type: "pkcs8" });
  const senderPub = new Uint8Array(createPublicKey(priv).export({ format: "der", type: "spki" }).subarray(-32));
  const pub = createPublicKey({ key: Buffer.concat([SPKI_X25519, recipient]), format: "der", type: "spki" });
  const shared = diffieHellman({ privateKey: priv, publicKey: pub });
  const k = new Uint8Array(hkdfSync("sha256", shared, Buffer.concat([senderPub, recipient]), HKDF_INFO_V2, 32));
  const nonce = randomBytes(24);
  const aad = Buffer.concat([
    AAD_DOMAIN_V2,
    lengthPrefixed(b.vaultId),
    be64(b.generation),
    be64(b.keyEpoch),
    lengthPrefixed(b.requestNonce),
    lengthPrefixed(b.origin),
    lengthPrefixed(b.accountId),
    lengthPrefixed(b.accountKeyId),
    lengthPrefixed(b.recipientKeyId),
    be64(b.recipientKeyEpoch),
    lengthPrefixed(b.signingKeyId),
    b.wrappedKeySha256,
    be64(b.registryVersion),
    b.registryDigest,
    recipient,
    senderPub,
  ]);
  const ct = sealXChaCha(k, nonce, key, aad);
  return `${PREFIX_V2}${Buffer.from(senderPub).toString("base64url")}:${nonce.toString("base64url")}:${Buffer.from(ct).toString("base64url")}`;
}

/** 形 2 の応答の項目（`AgentV2Meta` のキーと、ホストが JSON に書く名前）。 */
export const V2_REPLY_FIELDS: [keyof AgentV2Meta, string][] = [
  ["origin", "origin"],
  ["accountId", "account_id"],
  ["accountKeyId", "account_key_id"],
  ["recipientKeyId", "recipient_key_id"],
  ["recipientKeyEpoch", "recipient_key_epoch"],
  ["signingKeyId", "signing_key_id"],
  ["wrappedKeySha256", "wrapped_key_sha256"],
  ["registryVersion", "registry_version"],
  ["registryDigest", "registry_digest"],
];

/**
 * 常駐サービスの形 2 の応答 1 つ分を作る。値はサーバの行と署名鍵の確認値から組み立て、`wrapped` は
 * 本物と同じ形 2 で包む。`tamper` に項目を渡すと、包みは正しいまま応答の値だけを 1 つ変える
 * （照合が無ければ開けてしまう応答）。
 */
function v2Reply(
  reply: Record<string, unknown>,
  vaultKey: Uint8Array | null,
  recipient: Uint8Array,
  requestNonce: string,
  tamper: keyof AgentV2Meta | null,
  { server, baseUrl, email }: V2Source,
): Record<string, unknown> {
  const vault = server.vaults.get(reply.vault_id as string)!;
  const pin = server.creatorCheckpoints.get(email)!;
  const meta: AgentV2Meta = {
    origin: new URL(baseUrl).origin,
    accountId: server.user(email).accountId,
    accountKeyId: vault.account_key_id!,
    recipientKeyId: vault.recipient_key_id!,
    recipientKeyEpoch: vault.recipient_key_generation!,
    signingKeyId: vault.wrapped_key.split(":")[3]!,
    wrappedKeySha256: createHash("sha256").update(vault.wrapped_key).digest("base64url"),
    registryVersion: pin.version,
    registryDigest: pin.digest,
  };
  const wrapped = vaultKey
    ? wrapV2(recipient, vaultKey, {
      vaultId: reply.vault_id as string,
      generation: reply.generation as number,
      keyEpoch: reply.key_epoch as number,
      requestNonce,
      origin: meta.origin,
      accountId: meta.accountId,
      accountKeyId: meta.accountKeyId,
      recipientKeyId: meta.recipientKeyId,
      recipientKeyEpoch: meta.recipientKeyEpoch,
      signingKeyId: meta.signingKeyId,
      wrappedKeySha256: fromBase64Url(meta.wrappedKeySha256),
      registryVersion: meta.registryVersion,
      registryDigest: fromBase64Url(meta.registryDigest),
    })
    : null;
  const out: Record<string, unknown> = { ...reply, transfer_format: 2, wrapped };
  for (const [key, field] of V2_REPLY_FIELDS) out[field] = meta[key];
  if (tamper) {
    const field = V2_REPLY_FIELDS.find(([key]) => key === tamper)![1];
    const value = out[field];
    out[field] = typeof value === "number" ? value + 1 : `${String(value)}x`;
  }
  return out;
}

/** サーバの行を公開鍵ラップに変える（形 2 の照合の材料を作る）。 */
export function makePublicWrap(server: FakeServer, email: string, vaultId: string, accountKeyId = "a".repeat(32)): void {
  const vault = server.vaults.get(vaultId)!;
  vault.key_wrap_kind = "hpke";
  vault.account_key_id = accountKeyId;
  vault.recipient_key_id = "c".repeat(32);
  vault.recipient_key_generation = 1;
  vault.wrapped_key = `v1:creator-signed:ed25519:${"b".repeat(32)}:${"s".repeat(86)}:v1:vault-key:hpke-x25519-hkdf-sha256-chacha20poly1305:0123456789abcdef0123456789abcdef:${"x".repeat(43)}:${"y".repeat(43)}`;
  server.creatorCheckpoints.set(email, {
    account_id: server.user(email).accountId,
    account_key_id: vault.account_key_id,
    version: 1,
    digest: toBase64Url(randomBytes(32)),
  });
}

/**
 * `agent` を形 2 に対応させ、`platform` につなぐ。`FakeAgent` の応答を、要求された Vault だけ形 2 に組み直す。
 * `tamper` に項目を渡すと、応答の値だけを 1 つ変える。
 */
export function serveV2(agent: FakeAgent, platform: Pick<Platform, "connectNative">, source: V2Source, formats = [2, 3]): FakeAgentV2 {
  const requests = new Map<number, Record<string, unknown>>();
  let tamper: keyof AgentV2Meta | null = null;
  platform.connectNative = () => {
    const port = agent.connect();
    return {
      postMessage: (m: unknown) => {
        const msg = m as Record<string, unknown>;
        if (msg.type === "unlock" && typeof msg.id === "number") requests.set(msg.id, msg);
        port.postMessage(m);
      },
      onMessage: (listener) =>
        port.onMessage((m) => {
          const msg = m as Record<string, unknown>;
          if (msg.type === "status") {
            listener({ ...msg, transfer_formats: formats });
            return;
          }
          const req = msg.type === "result" && typeof msg.id === "number" ? requests.get(msg.id) : undefined;
          const result = msg.result as { vaults?: Record<string, unknown>[] } | undefined;
          if (msg.ok !== true || !req || !result?.vaults) {
            listener(m);
            return;
          }
          const v2Ids = (req.v2_vault_ids as string[] | undefined) ?? [];
          const recipient = new Uint8Array(Buffer.from(req.recipient as string, "base64"));
          const nonce = req.request_nonce as string;
          const v2 = agent as FakeAgentV2;
          const vaults = result.vaults.map((v) => {
            const key = agent.keys.get(v.vault_id as string)?.get(v.key_epoch as number);
            if (v2Ids.includes(v.vault_id as string) && v2.missingV2) {
              return v2Reply(v, null, recipient, nonce, tamper, source);
            }
            return v2Ids.includes(v.vault_id as string) && v.wrapped !== null && key
              ? v2Reply(v, key, recipient, nonce, tamper, source)
              : v;
          });
          listener({ ...msg, result: { ...result, vaults } });
        }),
      onDisconnect: (l) => port.onDisconnect(l),
      disconnect: () => port.disconnect(),
    };
  };
  Object.defineProperty(agent, "tamper", {
    get: () => tamper,
    set: (t: keyof AgentV2Meta | null) => {
      tamper = t;
    },
    configurable: true,
  });
  return agent as FakeAgentV2;
}
