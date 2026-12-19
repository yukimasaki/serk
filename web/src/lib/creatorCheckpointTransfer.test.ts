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
      .rejects.toThrow("Chrome 拡張をインストールしてください。");
  });

  it("つながる拡張が無い例外は、インストールを案内する", async () => {
    stubSend(async () => { throw new Error("Could not establish connection. Receiving end does not exist."); });
    await expect(webuiPairingTransport().commit(requestId, commitment))
      .rejects.toThrow("Chrome 拡張をインストールしてください。");
  });

  it("応答せずに port が閉じた例外は、更新を案内する", async () => {
    stubSend(async () => { throw new Error("The message port closed before a response was received."); });
    await expect(webuiPairingTransport().commit(requestId, commitment))
      .rejects.toThrow("Chrome 拡張を更新してください。");
  });

  it("応答が無い（知らない要求）ときも、更新を案内する", async () => {
    stubSend(async () => undefined);
    await expect(webuiPairingTransport().commit(requestId, commitment))
      .rejects.toThrow("Chrome 拡張を更新してください。");
  });

  it("理由の分からない失敗は、接続できないとだけ出す", async () => {
    stubSend(async () => ({ ok: false, error: {} }));
    await expect(webuiPairingTransport().commit(requestId, commitment))
      .rejects.toThrow("Windows サービスに接続できません。");
  });

  it("拡張が返した権限の文は、そのまま出す", async () => {
    stubSend(async () => ({ ok: false, error: { message: "このサーバを Chrome 拡張に登録してください。" } }));
    await expect(webuiPairingTransport().commit(requestId, commitment))
      .rejects.toThrow("このサーバを Chrome 拡張に登録してください。");
  });

  it("通信の許可が無いときは、見分けられるエラーで返す", async () => {
    stubSend(async () => ({ ok: false, error: { message: "このサーバを Chrome 拡張に登録してください。" } }));
    await expect(webuiPairingTransport().commit(requestId, commitment))
      .rejects.toBeInstanceOf(ExtensionHostPermissionError);
  });

  it("成功したら result を返す", async () => {
    stubSend(async () => ({ ok: true, result: { service_public: "B".repeat(43) } }));
    await expect(webuiPairingTransport().commit(requestId, commitment))
      .resolves.toEqual({ service_public: "B".repeat(43) });
  });
});
