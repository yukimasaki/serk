import { describe, expect, it, vi } from "vitest";
import { wrapWith } from "../test/fakeAgent";
import { AgentError, AgentLink, OPEN_TIMEOUT_MS, parseStatus, parseUnlockResult, supportsTransferV2, type NativePort } from "./agentLink";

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
    expect(parseStatus(STATUS)).toEqual({ locked: false, lockEpoch: 1, unlockGeneration: 2, policyVersion: 3, extensionVaults: ["w"], transferFormats: [1] });
    expect(parseStatus({ ...STATUS, locked: true })).toBeNull(); // ロック中なのに解錠の世代がある
    expect(parseStatus({ ...STATUS, lock_epoch: -1 })).toBeNull();
    expect(parseStatus({ ...STATUS, extension_vaults: [1] })).toBeNull();
    expect(parseStatus({ ...STATUS, locked: true, unlock_generation: null })).not.toBeNull();
  });

  it("対応している受け渡しの形は、古いサービスなら形 1 だけとみなす", () => {
    // 古いサービスは transfer_formats を省く（形 1 だけ）
    const v1 = parseStatus(STATUS)!;
    expect(v1.transferFormats).toEqual([1]);
    expect(supportsTransferV2(v1)).toBe(false);
    const v2 = parseStatus({ ...STATUS, transfer_formats: [1, 2] })!;
    expect(v2.transferFormats).toEqual([1, 2]);
    expect(supportsTransferV2(v2)).toBe(true);
    // 形の番号は 1 以上の整数だけ
    expect(parseStatus({ ...STATUS, transfer_formats: [] })).toEqual(expect.objectContaining({ transferFormats: [] }));
    expect(parseStatus({ ...STATUS, transfer_formats: [0] })).toBeNull();
    expect(parseStatus({ ...STATUS, transfer_formats: [1, "2"] })).toBeNull();
    expect(parseStatus({ ...STATUS, transfer_formats: [1.5] })).toBeNull();
    expect(parseStatus({ ...STATUS, transfer_formats: "1" })).toBeNull();
    expect(parseStatus({ ...STATUS, transfer_formats: null })).toBeNull();
  });

  it("求めた Vault と同じ順・同じ世代の応答だけを読む", () => {
    const asked = [{ vaultId: "w", generation: 1, keyEpoch: 2 }];
    const ok = { agent_unlocked: false, lock_epoch: 1, unlock_generation: 2, policy_version: 3, vaults: [{ vault_id: "w", generation: 1, key_epoch: 2, wrapped: "x" }] };
    expect(parseUnlockResult(ok, asked)?.vaults[0]?.wrapped).toBe("x");
    // 古いサービスは transfer_format を省く（形 1 とみなす）
    expect(parseUnlockResult(ok, asked)?.vaults[0]?.transferFormat).toBe(1);
    expect(parseUnlockResult({ ...ok, vaults: [{ ...ok.vaults[0], key_epoch: 1 }] }, asked)).toBeNull();
    expect(parseUnlockResult({ ...ok, vaults: [{ ...ok.vaults[0], vault_id: "z" }] }, asked)).toBeNull();
    expect(parseUnlockResult({ ...ok, vaults: [] }, asked)).toBeNull();
    expect(parseUnlockResult({ ...ok, vaults: [{ ...ok.vaults[0], wrapped: null }] }, asked)?.vaults[0]?.wrapped).toBeNull();
    expect(parseUnlockResult({ ...ok, vaults: [{ ...ok.vaults[0], transfer_format: 3 }] }, asked)).toBeNull();
  });

  it("形 2 の応答はメタデータの全 9 項目を読む", () => {
    const asked = [{ vaultId: "c", generation: 1, keyEpoch: 2 }];
    const item = {
      vault_id: "c",
      generation: 1,
      key_epoch: 2,
      wrapped: "x",
      transfer_format: 2,
      origin: "https://serk.example",
      account_id: "account",
      account_key_id: "account-key",
      recipient_key_id: "recipient-key",
      recipient_key_epoch: 4,
      signing_key_id: "signing-key",
      wrapped_key_sha256: "digest-of-wrap",
      registry_version: 7,
      registry_digest: "digest-of-registry",
    };
    const ok = { agent_unlocked: false, lock_epoch: 1, unlock_generation: 2, policy_version: 3, vaults: [item] };
    expect(parseUnlockResult(ok, asked, ["c"])?.vaults[0]).toEqual({
      vaultId: "c",
      generation: 1,
      keyEpoch: 2,
      wrapped: "x",
      transferFormat: 2,
      v2: {
        origin: "https://serk.example",
        accountId: "account",
        accountKeyId: "account-key",
        recipientKeyId: "recipient-key",
        recipientKeyEpoch: 4,
        signingKeyId: "signing-key",
        wrappedKeySha256: "digest-of-wrap",
        registryVersion: 7,
        registryDigest: "digest-of-registry",
      },
    });
    // 形 2 でも鍵を渡していない（wrapped が null）ときはメタデータを付けない
    const empty = parseUnlockResult({ ...ok, vaults: [{ ...item, wrapped: null }] }, asked, ["c"])?.vaults[0];
    expect(empty).toMatchObject({ wrapped: null, transferFormat: 2 });
    expect(empty?.v2).toBeUndefined();
    // 9 項目のどれかが欠ける・型が違えば読まない
    expect(parseUnlockResult({ ...ok, vaults: [{ ...item, signing_key_id: undefined }] }, asked, ["c"])).toBeNull();
    expect(parseUnlockResult({ ...ok, vaults: [{ ...item, recipient_key_epoch: "4" }] }, asked, ["c"])).toBeNull();
    expect(parseUnlockResult({ ...ok, vaults: [{ ...item, registry_version: -1 }] }, asked, ["c"])).toBeNull();
  });

  it("求めた形と違う形の応答は、開かずに捨てる（ADR 0014 の 9-5 #18）", () => {
    const asked = [{ vaultId: "w", generation: 1, keyEpoch: 2 }];
    const base = { agent_unlocked: false, lock_epoch: 1, unlock_generation: 2, policy_version: 3 };
    const v1 = { vault_id: "w", generation: 1, key_epoch: 2, wrapped: "x", transfer_format: 1 };
    const v2 = { ...v1, transfer_format: 2 };
    // 形 1 で求めた Vault に形 2 が返った
    expect(parseUnlockResult({ ...base, vaults: [v2] }, asked)).toBeNull();
    // 形 2 で求めた Vault に形 1 が返った
    expect(parseUnlockResult({ ...base, vaults: [v1] }, asked, ["w"])).toBeNull();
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

  it("状態を待っているあいだに閉じてつなぎ直したら、閉じたつなぎの待ちを返さない", async () => {
    vi.useFakeTimers();
    try {
      const ports = [manualPort(), manualPort()];
      let n = 0;
      const link = new AgentLink(() => ports[n++]!.port, { onStatus: vi.fn(), onDisconnect: vi.fn() });
      const first = link.open();
      link.close();
      const second = link.open();
      ports[1]!.emit(STATUS);
      expect((await second)?.policyVersion).toBe(3);
      await vi.advanceTimersByTimeAsync(OPEN_TIMEOUT_MS);
      expect(await first).toBeNull();
      expect(link.connected).toBe(true);
    } finally {
      vi.useRealTimers();
    }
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

  it("形 2 で求める Vault があるときだけ v2_vault_ids を送る", async () => {
    const p = manualPort();
    const link = new AgentLink(() => p.port, { onStatus: vi.fn(), onDisconnect: vi.fn() });
    const opened = link.open();
    p.emit(STATUS);
    await opened;
    const asked = [{ vaultId: "w", generation: 1, keyEpoch: 2 }];
    const result = { agent_unlocked: false, lock_epoch: 1, unlock_generation: 2, policy_version: 3, vaults: [{ vault_id: "w", generation: 1, key_epoch: 2, wrapped: "x" }] };

    const omitted = link.unlock(new Uint8Array(32).fill(1), "ab".repeat(16), asked);
    expect(p.sent[0]).not.toHaveProperty("v2_vault_ids");
    p.emit({ type: "result", id: (p.sent[0] as { id: number }).id, ok: true, result });
    await omitted;

    const empty = link.unlock(new Uint8Array(32).fill(1), "cd".repeat(16), asked, []);
    expect(p.sent[1]).not.toHaveProperty("v2_vault_ids");
    p.emit({ type: "result", id: (p.sent[1] as { id: number }).id, ok: true, result });
    await empty;

    const v2Item = {
      vault_id: "w",
      generation: 1,
      key_epoch: 2,
      wrapped: "x",
      transfer_format: 2,
      origin: "https://serk.example",
      account_id: "account",
      account_key_id: "account-key",
      recipient_key_id: "recipient-key",
      recipient_key_epoch: 4,
      signing_key_id: "signing-key",
      wrapped_key_sha256: "digest-of-wrap",
      registry_version: 7,
      registry_digest: "digest-of-registry",
    };
    const specified = link.unlock(new Uint8Array(32).fill(1), "ef".repeat(16), asked, ["w"]);
    expect(p.sent[2]).toMatchObject({ type: "unlock", v2_vault_ids: ["w"] });
    p.emit({ type: "result", id: (p.sent[2] as { id: number }).id, ok: true, result: { ...result, vaults: [v2Item] } });
    const got = await specified;
    expect(got.vaults[0]).toMatchObject({ vaultId: "w", transferFormat: 2, v2: { registryVersion: 7, signingKeyId: "signing-key" } });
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
