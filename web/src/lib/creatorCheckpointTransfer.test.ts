import { afterEach, describe, expect, it, vi } from "vitest";
import { ExtensionHostPermissionError, webuiPairingTransport } from "./creatorCheckpointTransfer";

const requestId = "A".repeat(22);
const commitment = "C".repeat(43);

afterEach(() => vi.unstubAllGlobals());

function stubSend(sendMessage: (id: string, message: unknown) => Promise<unknown>) {
  vi.stubGlobal("chrome", { runtime: { sendMessage } });
}

describe("ペアリングの要求の受け渡し", () => {
  it("拡張が無ければ、インストールを案内する", async () => {
    vi.stubGlobal("chrome", { runtime: {} });
    await expect(webuiPairingTransport().commit(requestId, commitment))
      .rejects.toThrow("Chrome 拡張機能をインストールしてください。");
  });

  it("つながる拡張が無い例外は、インストールを案内する", async () => {
    stubSend(async () => { throw new Error("Could not establish connection. Receiving end does not exist."); });
    await expect(webuiPairingTransport().commit(requestId, commitment))
      .rejects.toThrow("Chrome 拡張機能をインストールしてください。");
  });

  it("応答せずに port が閉じた例外は、更新を案内する", async () => {
    stubSend(async () => { throw new Error("The message port closed before a response was received."); });
    await expect(webuiPairingTransport().commit(requestId, commitment))
      .rejects.toThrow("Chrome 拡張機能を更新してください。");
  });

  it("応答が無い（知らない要求）ときも、更新を案内する", async () => {
    stubSend(async () => undefined);
    await expect(webuiPairingTransport().commit(requestId, commitment))
      .rejects.toThrow("Chrome 拡張機能を更新してください。");
  });

  it("理由の分からない失敗は、接続できないとだけ出す", async () => {
    stubSend(async () => ({ ok: false, error: {} }));
    await expect(webuiPairingTransport().commit(requestId, commitment))
      .rejects.toThrow("Windows サービスに接続できません。");
  });

  it.each(["このサーバを Chrome 拡張機能に登録してください。", "このサーバを Chrome 拡張に登録してください。"])(
    "通信の許可が無いと返ったら（%s）、見分けられるエラーにし、新しい用語の文を出す",
    async (message) => {
      stubSend(async () => ({ ok: false, error: { message } }));
      const err: unknown = await webuiPairingTransport().commit(requestId, commitment).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(ExtensionHostPermissionError);
      expect((err as Error).message).toBe("このサーバを Chrome 拡張機能に登録してください。");
    },
  );

  it("成功したら result を返す", async () => {
    stubSend(async () => ({ ok: true, result: { service_public: "B".repeat(43) } }));
    await expect(webuiPairingTransport().commit(requestId, commitment))
      .resolves.toEqual({ service_public: "B".repeat(43) });
  });
});
