import { describe, expect, it, vi } from "vitest";
import { wrapWith } from "../test/fakeAgent";
import { AgentError, AgentLink, parseStatus, parseUnlockResult, type NativePort } from "./agentLink";

/** 手で動かす Port。 */
function manualPort() {
  const msg: ((m: unknown) => void)[] = [];
  const disc: (() => void)[] = [];
  const sent: unknown[] = [];
  const port: NativePort = {
    postMessage: (m) => void sent.push(m),
    onMessage: (l) => void msg.push(l),
    onDisconnect: (l) => void disc.push(l),
    disconnect: vi.fn(),
  };
  return {
    port,
    sent,
    emit: (m: unknown) => msg.forEach((f) => f(m)),
    drop: () => disc.forEach((f) => f()),
  };
}

const STATUS = { type: "status", locked: false, lock_epoch: 1, unlock_generation: 2, policy_version: 3, extension_vaults: ["w"] };

describe("包み方（serk-core の transfer と同じ）", () => {
  it("golden vector と同じ値になる", () => {
    // crates/serk-core/src/test_vectors.rs の key_transfer
    const recipientPub = Buffer.from("7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13", "hex");
    const wrapped = wrapWith(new Uint8Array(32).fill(0x22), new Uint8Array(24).fill(0x33), recipientPub, new Uint8Array(32).fill(0x44), {
      vaultId: "01890a5d-ac96-774b-bcce-b302099a8057",
      generation: 2,
      keyEpoch: 3,
      requestNonce: "00112233445566778899aabbccddeeff",
    });
    expect(wrapped).toBe(
      "v1:x25519-xchacha20poly1305:D6poTtKIZ7l_Smot7l34zpdOdrcBjj8iocTPJnhXDyA:MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMz:7Uu6eh2jIliiXgmfnOKctTrusasPRsiZvfAmdMQpei3iHHdgKY4Nj6dC2JodGtZs",
    );
  });
});

describe("状態と応答の形", () => {
  it("状態の形が合わなければ読まない", () => {
    expect(parseStatus(STATUS)).toEqual({ locked: false, lockEpoch: 1, unlockGeneration: 2, policyVersion: 3, extensionVaults: ["w"] });
    expect(parseStatus({ ...STATUS, locked: true })).toBeNull(); // ロック中なのに解錠の世代がある
    expect(parseStatus({ ...STATUS, lock_epoch: -1 })).toBeNull();
    expect(parseStatus({ ...STATUS, extension_vaults: [1] })).toBeNull();
    expect(parseStatus({ ...STATUS, locked: true, unlock_generation: null })).not.toBeNull();
  });

  it("求めた Vault と同じ順・同じ世代の応答だけを読む", () => {
    const asked = [{ vaultId: "w", generation: 1, keyEpoch: 2 }];
    const ok = { agent_unlocked: false, lock_epoch: 1, unlock_generation: 2, policy_version: 3, vaults: [{ vault_id: "w", generation: 1, key_epoch: 2, wrapped: "x" }] };
    expect(parseUnlockResult(ok, asked)?.vaults[0]?.wrapped).toBe("x");
    expect(parseUnlockResult({ ...ok, vaults: [{ ...ok.vaults[0], key_epoch: 1 }] }, asked)).toBeNull();
    expect(parseUnlockResult({ ...ok, vaults: [{ ...ok.vaults[0], vault_id: "z" }] }, asked)).toBeNull();
    expect(parseUnlockResult({ ...ok, vaults: [] }, asked)).toBeNull();
    expect(parseUnlockResult({ ...ok, vaults: [{ ...ok.vaults[0], wrapped: null }] }, asked)?.vaults[0]?.wrapped).toBeNull();
  });
});

describe("AgentLink", () => {
  it("最初の状態が届いたらつながったとみなし、変わるたびに知らせる", async () => {
    const p = manualPort();
    const onStatus = vi.fn();
    const link = new AgentLink(() => p.port, { onStatus, onDisconnect: vi.fn() });
    const opened = link.open();
    expect(link.connected).toBe(false);
    p.emit(STATUS);
    expect(await opened).toMatchObject({ lockEpoch: 1 });
    expect(link.connected).toBe(true);
    p.emit({ ...STATUS, locked: true, unlock_generation: null });
    expect(onStatus).toHaveBeenLastCalledWith(expect.objectContaining({ locked: true }));
    // 形の違うメッセージは捨てる
    p.emit({ type: "status", locked: "no" });
    p.emit("?");
    expect(onStatus).toHaveBeenCalledTimes(2);
  });

  it("つなげなければ null を返し、onDisconnect は呼ばない", async () => {
    const p = manualPort();
    const onDisconnect = vi.fn();
    const link = new AgentLink(() => p.port, { onStatus: vi.fn(), onDisconnect });
    const opened = link.open();
    p.drop();
    expect(await opened).toBeNull();
    expect(onDisconnect).not.toHaveBeenCalled();
    vi.useFakeTimers();
    try {
      const q = manualPort();
      const link2 = new AgentLink(() => q.port, { onStatus: vi.fn(), onDisconnect });
      const opening = link2.open(100);
      await vi.advanceTimersByTimeAsync(150);
      expect(await opening).toBeNull();
      expect(link2.connected).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  });

  it("解錠の要求と応答を ID で対応づけ、つなぎが切れたら待っている要求を断る", async () => {
    const p = manualPort();
    const onDisconnect = vi.fn();
    const link = new AgentLink(() => p.port, { onStatus: vi.fn(), onDisconnect });
    const opened = link.open();
    p.emit(STATUS);
    await opened;
    const asked = [{ vaultId: "w", generation: 1, keyEpoch: 2 }];
    const pending = link.unlock(new Uint8Array(32).fill(1), "ab".repeat(16), asked);
    const sent = p.sent[0] as Record<string, unknown>;
    expect(sent).toMatchObject({ type: "unlock", request_nonce: "ab".repeat(16), vaults: [{ vault_id: "w", generation: 1, key_epoch: 2 }] });
    expect(Object.keys(sent).sort()).toEqual(["id", "recipient", "request_nonce", "type", "vaults"]);
    p.emit({ type: "result", id: (sent.id as number) + 1, ok: true, result: {} }); // 別の ID は捨てる
    p.emit({
      type: "result",
      id: sent.id,
      ok: true,
      result: { agent_unlocked: true, lock_epoch: 1, unlock_generation: 5, policy_version: 3, vaults: [{ vault_id: "w", generation: 1, key_epoch: 2, wrapped: "x" }] },
    });
    expect((await pending).unlockGeneration).toBe(5);

    const denied = link.unlock(new Uint8Array(32), "cd".repeat(16), asked);
    p.emit({ type: "result", id: (p.sent[1] as { id: number }).id, ok: false, error: { code: "denied", message: "m", reason: "hello_canceled" } });
    await expect(denied).rejects.toMatchObject({ code: "denied", reason: "hello_canceled" });

    const waiting = link.unlock(new Uint8Array(32), "ef".repeat(16), asked);
    p.drop();
    await expect(waiting).rejects.toBeInstanceOf(AgentError);
    expect(onDisconnect).toHaveBeenCalledTimes(1);
    expect(link.connected).toBe(false);
    await expect(link.unlock(new Uint8Array(32), "ef".repeat(16), asked)).rejects.toMatchObject({ code: "disconnected" });
  });
});
