import { createHash, createHmac, generateKeyPairSync } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { utf8 } from "../lib/encoding";
import { KdfUnavailableError, generate_secret_key } from "./index";
import { KeyringHost, READY_ID, type KeyringRequest, type KeyringResponse } from "./keyringHost";
import { KeyringClient, inProcessTransport, keyringClient, resetKeyringClientForTests } from "./remoteKeyring";

const KDF = { memory_kib: 8192, iterations: 1, parallelism: 1 };

/** テスト用の Worker。中で `KeyringHost` を動かし、やりとりは構造化複製で行う。 */
class FakeWorker {
  static created: FakeWorker[] = [];
  static failToLoad = false;
  /** 読み込めたあと、次の鍵導出の途中で止まる（ブラウザがメモリ不足で Worker を止めたことにする）。 */
  static crashOnDerive = false;
  onmessage: ((e: MessageEvent<KeyringResponse>) => void) | null = null;
  onerror: ((e: Event) => void) | null = null;
  readonly url: string;
  readonly options: WorkerOptions | undefined;
  received: KeyringRequest[] = [];
  private host = new KeyringHost();

  constructor(url: URL | string, options?: WorkerOptions) {
    this.url = String(url);
    this.options = options;
    FakeWorker.created.push(this);
    // 実物の Worker と同じく、読み込めたら知らせる。
    if (!FakeWorker.failToLoad) {
      setTimeout(() => this.onmessage?.(new MessageEvent("message", { data: { id: READY_ID, ok: true, value: null } })), 0);
    }
  }

  postMessage(data: KeyringRequest, transfer: Transferable[] = []) {
    const copy = structuredClone(data, { transfer });
    this.received.push(copy);
    if (FakeWorker.failToLoad || (FakeWorker.crashOnDerive && copy.op === "derive_first_stage")) {
      setTimeout(() => this.onerror?.(new Event("error")), 0);
      return;
    }
    void this.host.handle(copy).then((res) => this.onmessage?.(new MessageEvent("message", { data: res })));
  }
}

afterEach(() => {
  vi.unstubAllGlobals();
  FakeWorker.created = [];
  FakeWorker.failToLoad = false;
  FakeWorker.crashOnDerive = false;
  resetKeyringClientForTests();
});

describe("KeyringClient", () => {
  it("パスワードと Secret Key のバッファは Worker へ移し、画面のスレッドには残さない", async () => {
    const client = new KeyringClient(inProcessTransport());
    const password = utf8("correct horse battery staple");
    const secretKey = generate_secret_key();
    const keyring = await client.derive(password, secretKey, KDF, new Uint8Array(16));
    expect(password.byteLength).toBe(0);
    expect(secretKey.byteLength).toBe(0);
    const authKey = await keyring.takeAuthKey();
    expect(authKey).toHaveLength(32);
    await expect(keyring.takeAuthKey()).rejects.toThrow();
  });

  it("鍵束で Vault Key を作り、暗号化と復号を Worker で行う。捨てたあとの操作は失敗する", async () => {
    const client = new KeyringClient(inProcessTransport());
    const keyring = await client.derive(utf8("pw"), generate_secret_key(), KDF, new Uint8Array(16));
    const { wrapped, accountKeyId } = await keyring.createVaultKey("v1");
    expect(accountKeyId).toBeNull();
    const json = utf8(JSON.stringify({ name: "開発", description: "" }));
    const envelope = await keyring.encryptVaultMetadata("v1", json);
    expect(json.byteLength).toBe(0);
    expect(envelope).not.toContain("開発");
    const plain = await keyring.decryptVaultMetadata("v1", envelope);
    expect(JSON.parse(new TextDecoder().decode(plain))).toEqual({ name: "開発", description: "" });

    await keyring.forgetVault("v1");
    await expect(keyring.decryptVaultMetadata("v1", envelope)).rejects.toThrow();
    expect(await keyring.openVault("v1", 1, wrapped)).toBe(true);
    // 違う鍵の世代としては開けない（ADR 0013）。
    expect(await keyring.openVault("v1", 2, wrapped)).toBe(false);
    expect(await keyring.openVault("v1", 1, "v1:xchacha20poly1305:AAAA:AAAA")).toBe(false);

    keyring.free();
    await expect(keyring.openVault("v1", 1, wrapped)).rejects.toThrow();
  });

  it("同じ Windows サービスに登録した鍵束だけが Vault Key を封じられる", async () => {
    const client = new KeyringClient(inProcessTransport());
    const keyring = await client.derive(utf8("pw"), generate_secret_key(), KDF, new Uint8Array(16));
    const accountKeyId = await keyring.createAccountKey();
    await keyring.commitAccountKey(accountKeyId);
    const { wrapped } = await keyring.createVaultKey("v1");
    const origin = "https://example.com";
    const accountId = Buffer.alloc(16, 17).toString("base64url");
    const { code, sealed } = await keyring.prepareLocalPairing(origin, accountId);
    expect(await keyring.resumeLocalPairing(origin, accountId, sealed)).toBe(code);
    const shared = Buffer.from(code, "base64url");
    const authenticate = (domain: string, body: unknown) => {
      const content = Buffer.from(JSON.stringify(body));
      const length = Buffer.alloc(8);
      length.writeBigUInt64BE(BigInt(content.length));
      return createHmac("sha256", shared).update(domain).update(length).update(content).digest("base64url");
    };
    try {
      const pairingSlot = createHash("sha256").update(JSON.stringify([origin, accountId])).digest("base64url");
      const receipt = authenticate("serk/v1/web-local-paired\0", pairingSlot);
      // 確認値は slot の JSON 表記ではなく、サービスと共通の base64url のバイト列を認証する。
      const bytes = Buffer.from(pairingSlot);
      const length = Buffer.alloc(8);
      length.writeBigUInt64BE(BigInt(bytes.length));
      const confirmed = createHmac("sha256", shared).update("serk/v1/web-local-paired\0").update(length).update(bytes).digest("base64url");
      await expect(keyring.verifyLocalPairing(origin, accountId, sealed, receipt)).rejects.toThrow();
      await expect(keyring.verifyLocalPairing(origin, accountId, sealed, confirmed)).resolves.toBeUndefined();
      const scope = {
        origin, account_id: accountId, account_key_id: accountKeyId,
        subject: { purpose: "vault_key", vault_id: "v1", generation: 1, key_epoch: 1 },
      };
      const { publicKey } = generateKeyPairSync("x25519");
      const request = {
        scope,
        service_id: authenticate("serk/v1/web-local-service\0", [origin, accountId]),
        request_id: Buffer.alloc(16, 23).toString("base64url"),
        expires_at_ms: Date.now() + 60_000,
        recipient: publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64url"),
      };
      const offer = JSON.stringify({ request, authentication: authenticate("serk/v1/web-local-request\0", request) });
      const expected = JSON.stringify(scope);

      await expect(keyring.verifyLocalOffer(offer, expected, sealed)).resolves.toBeUndefined();
      const reply = JSON.parse(await keyring.sealLocalVault(offer, expected, sealed, wrapped)) as { ciphertext: string; authentication: string };
      expect(reply.ciphertext).toHaveLength(64);
      expect(reply.authentication).toHaveLength(43);
      await expect(keyring.sealLocalVault(offer, expected, sealed, "v1:hpke:opaque")).rejects.toThrow();
      await expect(keyring.sealLocalCheckpoint(offer, expected, sealed, "{}")).rejects.toThrow();
      const wrongPair = await keyring.prepareLocalPairing(origin, accountId);
      await expect(keyring.sealLocalVault(offer, expected, wrongPair.sealed, wrapped)).rejects.toThrow();
    } finally {
      shared.fill(0);
      keyring.free();
    }
  });

  it("ペアリングの状態は Worker の中だけに置き、B が URL と違えば値を返さない", async () => {
    const client = new KeyringClient(inProcessTransport());
    const keyring = await client.derive(utf8("pw"), generate_secret_key(), KDF, new Uint8Array(16));
    const accountKeyId = await keyring.createAccountKey();
    await keyring.commitAccountKey(accountKeyId);
    const { publicKey } = generateKeyPairSync("x25519");
    const service = publicKey.export({ type: "spki", format: "der" }).subarray(-32);
    const origin = "https://example.com";
    const accountId = Buffer.alloc(16, 17).toString("base64url");
    const requestId = Buffer.alloc(16, 23).toString("base64url");
    const reply = (servicePublic: Buffer) => JSON.stringify({
      service_public: servicePublic.toString("base64url"),
      service_random: Buffer.alloc(32, 5).toString("base64url"),
      account_tag: "0123456789ab",
      replace: false,
      expires_at_ms: Date.now() + 60_000,
    });

    const pairing = await client.webuiPairing(requestId, origin, accountId, new Uint8Array(service), false);
    expect(await pairing.commit()).toHaveLength(32);
    const response = await pairing.respond(keyring, reply(Buffer.from(service)));
    expect(response.code).toMatch(/^[0-9]{6}$/);
    // K は Account Key で封じた文字列にだけ入り、平文では返らない
    expect(response.sealed).not.toBe("");
    expect(response.browser_public).toHaveLength(32);
    expect(response.browser_random).toHaveLength(32);
    // 状態は使い切る（同じ要求で 2 回目は応じられない）
    await expect(pairing.respond(keyring, reply(Buffer.from(service)))).rejects.toThrow();

    // サービスの公開鍵が URL で受け取った値と違えば断る
    const other = await client.webuiPairing(requestId, origin, accountId, new Uint8Array(service), false);
    await expect(other.respond(keyring, reply(Buffer.alloc(32, 9)))).rejects.toThrow();
    keyring.free();
  });

  it("Worker を使える環境では、鍵束を Worker の中に置く", async () => {
    vi.stubGlobal("Worker", FakeWorker);
    const client = keyringClient();
    const keyring = await client.derive(utf8("pw"), generate_secret_key(), KDF, new Uint8Array(16));
    await keyring.createVaultKey("v1");
    const worker = FakeWorker.created.at(-1)!;
    expect(worker.url).toContain("keyring.worker.ts");
    expect(worker.options).toEqual({ type: "module" });
    expect(worker.received.map((r) => r.op)).toEqual(["derive", "create_vault_key"]);
  });

  it("Worker が読み込めなかったら WasmLoadError にし、次は Worker を作り直す", async () => {
    vi.stubGlobal("Worker", FakeWorker);
    FakeWorker.failToLoad = true;
    const first = keyringClient();
    await expect(first.derive(utf8("pw"), generate_secret_key(), KDF, new Uint8Array(16))).rejects.toMatchObject({
      name: "WasmLoadError",
    });
    FakeWorker.failToLoad = false;
    const second = keyringClient();
    expect(second).not.toBe(first);
    await expect(second.derive(utf8("pw"), generate_secret_key(), KDF, new Uint8Array(16))).resolves.toBeDefined();
  });

  it("読み込めたあと、鍵導出の途中で Worker が止まったら KdfUnavailableError にする", async () => {
    vi.stubGlobal("Worker", FakeWorker);
    FakeWorker.crashOnDerive = true;
    const client = keyringClient();
    // 読み込めたことの知らせを受け取ってから導出する。
    await new Promise((resolve) => setTimeout(resolve, 0));
    await expect(
      client.deriveFirstStage(utf8("pw"), generate_secret_key(), KDF, new Uint8Array(16)),
    ).rejects.toBeInstanceOf(KdfUnavailableError);
    // 止まった Worker は作り直す。
    FakeWorker.crashOnDerive = false;
    expect(keyringClient()).not.toBe(client);
  });

  it("第 1 段から鍵束を作り、ほかの鍵束の Master Key でラップし直して入れ替える", async () => {
    const client = new KeyringClient(inProcessTransport());
    const password = utf8("pw");
    const stage = await client.deriveFirstStage(password, generate_secret_key(), KDF, new Uint8Array(16));
    expect(password.byteLength).toBe(0);
    expect(await stage.takeAuthKey()).toHaveLength(32);
    await expect(stage.takeAuthKey()).rejects.toThrow();

    const current = await stage.keyring(null);
    const { wrapped: wrappedV1 } = await current.createVaultKey("v1");
    const salt = new Uint8Array(16).fill(7);
    const candidate = await stage.keyring({ memoryKib: 16, iterations: 1, parallelism: 1, salt });
    const [rewrapped] = await current.rewrapVaults(candidate, [{ vaultId: "v1", keyEpoch: 1 }]);
    expect(rewrapped).not.toBe(wrappedV1);
    // 開いていない Vault はラップし直せない。
    await expect(current.rewrapVaults(candidate, [{ vaultId: "v2", keyEpoch: 1 }])).rejects.toThrow();

    await current.adoptMaster(candidate);
    await expect(candidate.openVault("v1", 1, rewrapped!)).rejects.toThrow();
    expect(await current.openVault("v1", 1, rewrapped!)).toBe(true);
    expect(await current.openVault("v1", 1, wrappedV1)).toBe(false);

    // 作業領域を確保できないコストは、Worker を止めずに KdfUnavailableError になる。
    await expect(
      stage.keyring({ memoryKib: 2 * 1024 * 1024, iterations: 1, parallelism: 1, salt }),
    ).rejects.toBeInstanceOf(KdfUnavailableError);
    expect(await (await stage.keyring(null)).openVault("v1", 1, wrappedV1)).toBe(true);

    stage.free();
    await expect(stage.keyring(null)).rejects.toThrow();
  });
});
