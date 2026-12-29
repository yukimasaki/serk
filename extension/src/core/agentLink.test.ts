import { describe, expect, it, vi } from "vitest";
import { wrapWith } from "../test/fakeAgent";
import { AgentError, AgentLink, OPEN_TIMEOUT_MS, parseStatus, parseUnlockResult, statusFor, supportsScopedTransfer, supportsTransferV2, type NativePort } from "./agentLink";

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

const PEER = { origin: "https://serk.example.com", accountId: "d3d3d3d3d3d3d3d3d3d3dw" };
/** 応答が返す相手。 */
const PEER_REPLY = { origin: PEER.origin, account_id: PEER.accountId };
const STATUS = { type: "status", locked: false, lock_epoch: 1, unlock_generation: 2, policy_version: 3, extension_permissions: [{ vault_id: "w", ...PEER_REPLY }] };

describe("包み方（serk-core の transfer と同じ）", () => {
  it("golden vector と同じ値になる", () => {
    // crates/serk-core/src/test_vectors.rs の key_transfer
    const recipientPub = Buffer.from("7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13", "hex");
    const wrapped = wrapWith(new Uint8Array(32).fill(0x22), new Uint8Array(24).fill(0x33), recipientPub, new Uint8Array(32).fill(0x44), {
      vaultId: "01890a5d-ac96-774b-bcce-b302099a8057",
      generation: 2,
      keyEpoch: 3,
      requestNonce: "00112233445566778899aabbccddeeff",
      ...PEER,
    });
    expect(wrapped).toBe(
      "v3:x25519-xchacha20poly1305:D6poTtKIZ7l_Smot7l34zpdOdrcBjj8iocTPJnhXDyA:MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMz:1rs6XCQdaHDtcxrAKYStLUt2RasNJcZSZohIiitlRJ8dgcjapAI2qUBUlIXDNOib",
    );
  });
});

describe("状態と応答の形", () => {
  const read = (status: ReturnType<typeof parseStatus>) => {
    if (status === null || status === "outdated") throw new Error(String(status));
    return status;
  };

  it("状態の形が合わなければ読まない", () => {
    expect(parseStatus(STATUS)).toEqual({ locked: false, lockEpoch: 1, unlockGeneration: 2, policyVersion: 3, permissions: [{ vaultId: "w", ...PEER }], transferFormats: [1], unlockSession: null, unlockTimeoutSecs: 900 });
    expect(parseStatus({ ...STATUS, locked: true })).toBeNull(); // ロック中なのに解錠の世代がある
    expect(parseStatus({ ...STATUS, lock_epoch: -1 })).toBeNull();
    expect(parseStatus({ ...STATUS, locked: true, unlock_generation: null })).not.toBeNull();
  });

  it("解錠セッションの番号と解錠の時間を読む。番号の形が違えば、無いとみなす", () => {
    expect(parseStatus({ ...STATUS, unlock_session: "boot-1", unlock_timeout_secs: 60 })).toMatchObject({ unlockSession: "boot-1", unlockTimeoutSecs: 60 });
    for (const bad of [null, 1, "", "x".repeat(129), {}]) {
      expect(parseStatus({ ...STATUS, unlock_session: bad })).toMatchObject({ unlockSession: null });
    }
    for (const bad of [0, -1, 1.5, "60"]) expect(parseStatus({ ...STATUS, unlock_timeout_secs: bad })).toBeNull();
  });

  it("許可の一覧が無いか、相手の分からないものがあれば、更新が要るとみなす", () => {
    for (const bad of [undefined, null, "w", ["w"], [{ vault_id: "w" }], [{ vault_id: "w", origin: PEER.origin }], [{ ...PEER_REPLY, vault_id: 1 }]]) {
      expect(parseStatus({ ...STATUS, extension_permissions: bad })).toBe("outdated");
    }
    expect(parseStatus({ ...STATUS, extension_permissions: [] })).toMatchObject({ permissions: [] });
  });

  it("許可の一覧を、サーバとアカウントの組で絞る", () => {
    const at = (vaultId: string, over: Partial<typeof PEER> = {}) => ({ vaultId, ...PEER, ...over });
    const status = {
      locked: false, lockEpoch: 1, unlockGeneration: 1, policyVersion: 1, transferFormats: [2, 3], unlockSession: null, unlockTimeoutSecs: 900,
      permissions: [at("a"), at("b", { accountId: "other" }), at("c", { origin: "https://other.example.com" }), at("a", { accountId: "other" })],
    };
    expect(statusFor(status, PEER.origin, PEER.accountId).extensionVaults).toEqual(["a"]);
    expect(statusFor(status, PEER.origin, null).extensionVaults).toEqual(["a", "b"]);
    expect(statusFor(status, null, PEER.accountId).extensionVaults).toEqual([]);
  });

  it("対応している受け渡しの形は、古いサービスなら形 1 だけとみなす", () => {
    // 古いサービスは transfer_formats を省く（形 1 だけ）
    const v1 = read(parseStatus(STATUS));
    expect(v1.transferFormats).toEqual([1]);
    expect(supportsTransferV2(v1)).toBe(false);
    expect(supportsScopedTransfer(v1)).toBe(false);
    const v2 = read(parseStatus({ ...STATUS, transfer_formats: [1, 2] }));
    expect(v2.transferFormats).toEqual([1, 2]);
    expect(supportsTransferV2(v2)).toBe(true);
    expect(supportsScopedTransfer(v2)).toBe(false);
    const v3 = read(parseStatus({ ...STATUS, transfer_formats: [2, 3] }));
    expect(supportsTransferV2(v3)).toBe(true);
    expect(supportsScopedTransfer(v3)).toBe(true);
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
    const ok = { agent_unlocked: false, lock_epoch: 1, unlock_generation: 2, policy_version: 3, ...PEER_REPLY, vaults: [{ vault_id: "w", generation: 1, key_epoch: 2, wrapped: "x", transfer_format: 3 }] };
    expect(parseUnlockResult(ok, asked, PEER)?.vaults[0]?.wrapped).toBe("x");
    expect(parseUnlockResult(ok, asked, PEER)?.vaults[0]?.transferFormat).toBe(3);
    expect(parseUnlockResult({ ...ok, vaults: [{ ...ok.vaults[0], key_epoch: 1 }] }, asked, PEER)).toBeNull();
    expect(parseUnlockResult({ ...ok, vaults: [{ ...ok.vaults[0], vault_id: "z" }] }, asked, PEER)).toBeNull();
    expect(parseUnlockResult({ ...ok, vaults: [] }, asked, PEER)).toBeNull();
    expect(parseUnlockResult({ ...ok, vaults: [{ ...ok.vaults[0], wrapped: null }] }, asked, PEER)?.vaults[0]?.wrapped).toBeNull();
    expect(parseUnlockResult({ ...ok, vaults: [{ ...ok.vaults[0], transfer_format: 4 }] }, asked, PEER)).toBeNull();
  });

  it("応答の相手（origin とアカウント ID）が送った値と違うか無ければ、応答ごと捨てる（#368）", () => {
    const asked = [{ vaultId: "w", generation: 1, keyEpoch: 2 }];
    const ok = { agent_unlocked: false, lock_epoch: 1, unlock_generation: 2, policy_version: 3, ...PEER_REPLY, vaults: [{ vault_id: "w", generation: 1, key_epoch: 2, wrapped: "x", transfer_format: 3 }] };
    expect(parseUnlockResult(ok, asked, PEER)).not.toBeNull();
    for (const changed of [
      { origin: "https://other.example.com" },
      { origin: undefined },
      { account_id: "AgICAgICAgICAgICAgICAg" },
      { account_id: undefined },
    ]) {
      expect(parseUnlockResult({ ...ok, ...changed }, asked, PEER)).toBeNull();
    }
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
    const ok = { agent_unlocked: false, lock_epoch: 1, unlock_generation: 2, policy_version: 3, ...PEER_REPLY, vaults: [item] };
    expect(parseUnlockResult(ok, asked, PEER, ["c"])?.vaults[0]).toEqual({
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
    const empty = parseUnlockResult({ ...ok, vaults: [{ ...item, wrapped: null }] }, asked, PEER, ["c"])?.vaults[0];
    expect(empty).toMatchObject({ wrapped: null, transferFormat: 2 });
    expect(empty?.v2).toBeUndefined();
    // 9 項目のどれかが欠ける・型が違えば読まない
    expect(parseUnlockResult({ ...ok, vaults: [{ ...item, signing_key_id: undefined }] }, asked, PEER, ["c"])).toBeNull();
    expect(parseUnlockResult({ ...ok, vaults: [{ ...item, recipient_key_epoch: "4" }] }, asked, PEER, ["c"])).toBeNull();
    expect(parseUnlockResult({ ...ok, vaults: [{ ...item, registry_version: -1 }] }, asked, PEER, ["c"])).toBeNull();
  });

  it("求めた形と違う形の応答は、開かずに捨てる（ADR 0014 の 9-5 #18）", () => {
    const asked = [{ vaultId: "w", generation: 1, keyEpoch: 2 }];
    const base = { agent_unlocked: false, lock_epoch: 1, unlock_generation: 2, policy_version: 3, ...PEER_REPLY };
    const reply = (transfer_format?: number) => ({ ...base, vaults: [{ vault_id: "w", generation: 1, key_epoch: 2, wrapped: "x", transfer_format }] });
    // 形 3 で求めた Vault に、形 1・形 2・形の無い応答が返った
    for (const format of [1, 2, undefined]) expect(parseUnlockResult(reply(format), asked, PEER)).toBeNull();
    // 形 2 で求めた Vault に、形 1・形 3 が返った
    for (const format of [1, 3, undefined]) expect(parseUnlockResult(reply(format), asked, PEER, ["w"])).toBeNull();
  });
});

describe("AgentLink", () => {
  it("checkpoint_begin の要求を送り、登録画面の URL を検証して返す", async () => {
    const p = manualPort();
    const link = new AgentLink(() => p.port, { onStatus: vi.fn(), onDisconnect: vi.fn() });
    const opened = link.open();
    p.emit(STATUS);
    await opened;
    const requestId = "AAAAAAAAAAAAAAAAAAAAAA";
    const page = `https://serk.example.com/setup/creator-checkpoint#request=${requestId}`;
    const call = link.checkpointBegin("https://serk.example.com", PEER.accountId, "a".repeat(32));
    expect(p.sent.at(-1)).toEqual({
      id: 1, type: "checkpoint_begin", checkpoint_origin: "https://serk.example.com",
      checkpoint_account_id: PEER.accountId, account_key_id: "a".repeat(32),
    });
    p.emit({ type: "result", id: 1, ok: true, result: { page } });
    expect(await call).toEqual({ page });

    const bad = link.checkpointBegin("https://serk.example.com", PEER.accountId, "a".repeat(32));
    p.emit({ type: "result", id: 2, ok: true, result: { page: "https://other.example.com/setup/creator-checkpoint#request=" + requestId } });
    await expect(bad).rejects.toBeInstanceOf(AgentError);
  });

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
    const result = { agent_unlocked: false, lock_epoch: 1, unlock_generation: 2, policy_version: 3, ...PEER_REPLY, vaults: [{ vault_id: "w", generation: 1, key_epoch: 2, wrapped: "x", transfer_format: 3 }] };

    const omitted = link.unlock(new Uint8Array(32).fill(1), "ab".repeat(16), PEER, asked);
    expect(p.sent[0]).not.toHaveProperty("v2_vault_ids");
    p.emit({ type: "result", id: (p.sent[0] as { id: number }).id, ok: true, result });
    await omitted;

    const empty = link.unlock(new Uint8Array(32).fill(1), "cd".repeat(16), PEER, asked, []);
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
    const specified = link.unlock(new Uint8Array(32).fill(1), "ef".repeat(16), PEER, asked, ["w"]);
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
    const pending = link.unlock(new Uint8Array(32).fill(1), "ab".repeat(16), PEER, asked);
    const sent = p.sent[0] as Record<string, unknown>;
    expect(sent).toMatchObject({ type: "unlock", ...PEER_REPLY, request_nonce: "ab".repeat(16), vaults: [{ vault_id: "w", generation: 1, key_epoch: 2 }] });
    expect(Object.keys(sent).sort()).toEqual(["account_id", "id", "origin", "recipient", "request_nonce", "type", "vaults"]);
    p.emit({ type: "result", id: (sent.id as number) + 1, ok: true, result: {} }); // 別の ID は捨てる
    p.emit({
      type: "result",
      id: sent.id,
      ok: true,
      result: { agent_unlocked: true, lock_epoch: 1, unlock_generation: 5, policy_version: 3, ...PEER_REPLY, vaults: [{ vault_id: "w", generation: 1, key_epoch: 2, wrapped: "x", transfer_format: 3 }] },
    });
    expect((await pending).unlockGeneration).toBe(5);

    const denied = link.unlock(new Uint8Array(32), "cd".repeat(16), PEER, asked);
    p.emit({ type: "result", id: (p.sent[1] as { id: number }).id, ok: false, error: { code: "denied", message: "m", reason: "hello_canceled" } });
    await expect(denied).rejects.toMatchObject({ code: "denied", reason: "hello_canceled" });

    const waiting = link.unlock(new Uint8Array(32), "ef".repeat(16), PEER, asked);
    p.drop();
    await expect(waiting).rejects.toBeInstanceOf(AgentError);
    expect(onDisconnect).toHaveBeenCalledTimes(1);
    expect(link.connected).toBe(false);
    await expect(link.unlock(new Uint8Array(32), "ef".repeat(16), PEER, asked)).rejects.toMatchObject({ code: "disconnected" });
  });
});
