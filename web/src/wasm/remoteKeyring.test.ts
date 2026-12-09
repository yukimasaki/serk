import { afterEach, describe, expect, it, vi } from "vitest";
import { utf8 } from "../lib/encoding";
import { generate_secret_key } from "./index";
import { KeyringHost, type KeyringRequest, type KeyringResponse } from "./keyringHost";
import { KeyringClient, inProcessTransport, keyringClient } from "./remoteKeyring";

const KDF = { memory_kib: 8192, iterations: 1, parallelism: 1 };

/** テスト用の Worker。中で `KeyringHost` を動かし、やりとりは構造化複製で行う。 */
class FakeWorker {
  static created: FakeWorker[] = [];
  static failToLoad = false;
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
  }

  postMessage(data: KeyringRequest, transfer: Transferable[] = []) {
    const copy = structuredClone(data, { transfer });
    this.received.push(copy);
    if (FakeWorker.failToLoad) {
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
    const wrapped = await keyring.createVaultKey("v1");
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
});
