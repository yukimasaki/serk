/**
 * 鍵の階層の版 2（ADR 0017 の 1・5）：WebUI が、Account Key を挟んだアカウントを開き、書き込みに版 2 の
 * 欄を付けること。版 2 への切り替えは別の端末（`upgradeAccountToV2`）が行う。
 */
import { createHash, createHmac, generateKeyPairSync } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiClient, ApiError, type CreatorRegistry, type MasterKdf } from "../api/client";
import { FakeServer } from "../test/fakeServer";
import { upgradeAccountToV2 } from "../test/keyHierarchy";
import { addPublicVaultWrap } from "../test/publicVault";
import { HIERARCHY_UNSUPPORTED, KEY_SETTINGS_ROLLED_BACK } from "./kdfState";
import { KEY_SETTINGS_CHANGED, UserError, VaultSession, newSecretKey, registerAccount } from "./session";
import type { LocalTransferOffer, LocalTransferScope } from "./localTransfer";
import { emptyPayload, type ItemPayload } from "./types";

const EMAIL = "user@example.com";
const PASSWORD = "correct horse battery staple";
const TARGET = { memory_kib: 128, iterations: 1, parallelism: 1 };
const HIGHER = { memory_kib: 256, iterations: 1, parallelism: 1 };

let server: FakeServer;

beforeEach(() => {
  localStorage.clear();
  server = new FakeServer();
  server.install();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

function payload(title: string, secret = "s3cret"): ItemPayload {
  return {
    ...emptyPayload(),
    title,
    sections: [{ name: "", fields: [{ name: "password", value: secret, type: "hidden", protected: false }] }],
  };
}

const login = (secretKey: string) => VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
const posts = (path: string) => server.requests.filter((r) => r.method === "POST" && r.path === `/api/v1${path}`);

/** 第 2 段を持つアカウントに Vault とアイテムを作り、別の端末で版 2 に切り替える。 */
async function v2Account(accountId?: string): Promise<{ secretKey: string; vaultId: string; itemId: string; accountKeyId: string }> {
  server.kdfTarget = TARGET;
  const secretKey = newSecretKey();
  await registerAccount(new ApiClient(), EMAIL, PASSWORD, secretKey);
  if (accountId) server.user(EMAIL).accountId = accountId;
  const session = await login(secretKey);
  const vaultId = await session.createVault("開発");
  const itemId = await session.createItem(vaultId, payload("GitHub", "ghp_xxx"));
  await session.logout();
  // 版 2 への切り替えを受け付けるサーバにしてから、別の端末で切り替える（WebUI は版 1 のあいだ切り替えない）。
  server.keyHierarchyV2 = true;
  const accountKeyId = await upgradeAccountToV2(EMAIL, PASSWORD, secretKey);
  expect(server.user(EMAIL)).toMatchObject({ keyHierarchy: 2, accountKeyId, masterGeneration: 2 });
  return { secretKey, vaultId, itemId, accountKeyId };
}

describe("鍵の階層の版 2", () => {
  it("ログインで Account Key を開き、Account Key でラップした Vault Key でアイテムを復号する", async () => {
    const { secretKey, vaultId, itemId } = await v2Account();
    const session = await login(secretKey);
    expect(session.getSnapshot().vaults.map((v) => v.meta?.name)).toEqual(["開発"]);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    // 鍵と平文はサーバに送らない。
    const all = JSON.stringify(server.requests.map((r) => r.body));
    expect(all).not.toContain(PASSWORD);
    expect(all).not.toContain("ghp_xxx");
  });

  it("初回のログインで、Account Key で封印した秘密鍵と公開鍵の MAC を登録する", async () => {
    server.accountApi = true;
    const { secretKey, accountKeyId } = await v2Account();
    const initial = await login(secretKey);
    const state = server.accountEncryption.get(EMAIL)!;
    expect(state).toMatchObject({ last_generation: 1, key: { account_key_id: accountKeyId, generation: 1 } });
    await initial.logout();
    const puts = () => server.requests.filter((r) => r.method === "PUT" && r.path === "/api/v1/account/encryption-key");
    expect(puts()).toHaveLength(1);
    expect(Object.keys(state.key!).sort()).toEqual([
      "account_key_id", "generation", "key_id", "public_key", "public_key_mac", "wrapped_private_key",
    ]);

    const api = new ApiClient();
    const read = vi.spyOn(api, "accountEncryptionKey").mockResolvedValueOnce({ ...state, last_generation: 0, key: null });
    const put = vi.spyOn(api, "putAccountEncryptionKey").mockRejectedValueOnce(
      new ApiError(409, { error: "account_encryption_key_exists" }),
    );
    // 別の端末が先に登録したレコードを、MAC と封印の照合を経て採用する。
    const next = await VaultSession.login(api, EMAIL, PASSWORD, secretKey);
    expect(read).toHaveBeenCalledTimes(2);
    await expect(next.prepareAccountEncryptionKey()).resolves.toEqual(state.key);

    server.accountEncryption.set(EMAIL, {
      ...state, key: { ...state.key!, wrapped_private_key: "invalid" },
    });
    await expect(next.prepareAccountEncryptionKey()).rejects.toThrow("公開鍵を確認できません");
    expect(put).toHaveBeenCalledTimes(1);
    await next.logout();
  });

  it("公開鍵ラップの Vault を新しい Account Key に移し、受取先と署名鍵一覧を切り替える", async () => {
    server.accountApi = true;
    const accountId = "AAAAAAAAAAAAAAAAAAAAAA";
    const { secretKey, vaultId, itemId, accountKeyId } = await v2Account(accountId);
    await addPublicVaultWrap(server, "", EMAIL, PASSWORD, secretKey, vaultId);
    const session = await login(secretKey);
    const oldPairing = await session.prepareLocalPairing();
    localStorage.setItem("serk.webPairing." + accountId, oldPairing.sealed);
    await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
    await session.continueAccountKeyRotation();
    const vault = server.vaults.get(vaultId)!;
    expect(vault.account_key_id).not.toBe(accountKeyId);
    expect(vault.key_wrap_kind).toBe("symmetric");
    expect(server.accountEncryption.get(EMAIL)).toMatchObject({
      last_generation: 2, key: { generation: 2, account_key_id: vault.account_key_id },
    });
    expect(server.creatorRegistries.get(EMAIL)).toMatchObject({
      account_key_id: vault.account_key_id, version: 1, signers: [],
    });
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    await expect(session.prepareAccountEncryptionKey()).resolves.toMatchObject({ generation: 2 });
    await expect(session.verifiedCreatorCheckpoint()).resolves.toMatchObject({ version: 1 });
    expect((await session.prepareLocalPairing()).code).not.toBe(oldPairing.code);
    await session.logout();
  });

  it("作り直しを始める操作では、以前の控えより新しい旧鍵の署名鍵一覧を採用しない", async () => {
    server.accountApi = true;
    const { secretKey, vaultId } = await v2Account();
    const newer: CreatorRegistry[] = [];
    await addPublicVaultWrap(server, "", EMAIL, PASSWORD, secretKey, vaultId, newer);
    const session = await login(secretKey);
    server.creatorRegistries.set(EMAIL, newer[0]!);
    await expect(session.beginAccountKeyRotation(PASSWORD, secretKey, []))
      .rejects.toThrow("署名を確認できません");
    expect(posts("/account/account-key/rotation")).toHaveLength(0);
    await session.logout();
  });

  it("ログイン済みの鍵束はペアリングの照合を経た署名鍵だけを登録する", async () => {
    server.accountApi = true;
    const accountId = "AAAAAAAAAAAAAAAAAAAAAA";
    const { secretKey, accountKeyId } = await v2Account(accountId);
    const session = await VaultSession.login(
      new ApiClient(), EMAIL, PASSWORD, secretKey, undefined, undefined, undefined, undefined, true,
    );
    const { code, sealed } = await session.prepareLocalPairing();
    const origin = window.location.origin;
    const mac = (domain: string, message: string) => {
      const length = Buffer.alloc(8);
      length.writeBigUInt64BE(BigInt(Buffer.byteLength(message)));
      return createHmac("sha256", Buffer.from(code, "base64url"))
        .update(domain).update(length).update(message).digest("base64url");
    };
    const serviceScope = JSON.stringify([origin, accountId]);
    const slot = createHash("sha256").update(serviceScope).digest("base64url");
    await session.saveLocalPairing(sealed, mac("serk/v1/web-local-paired\0", slot));
    const signingKey = generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" }).x!;
    const signerId = createHash("sha256").update(Buffer.from(signingKey, "base64url")).digest("hex").slice(0, 32);
    const scope: LocalTransferScope = {
      origin, account_id: accountId, account_key_id: accountKeyId,
      subject: { purpose: "creator_registration", account_tag: "001122334455",
        signer_id: signerId, service_id: "ab".repeat(16), public_key: signingKey, initialize: true },
    };
    const request = {
      scope,
      service_id: mac("serk/v1/web-local-service\0", serviceScope),
      request_id: "AQEBAQEBAQEBAQEBAQEBAQ",
      expires_at_ms: Date.now() + 60_000,
      recipient: generateKeyPairSync("x25519").publicKey.export({ format: "jwk" }).x!,
    };
    const offer: LocalTransferOffer = {
      request, authentication: mac("serk/v1/web-local-request\0", JSON.stringify(request)),
    };
    const sendMessage = vi.fn(async () => ({ ok: true, result: { stored: true } }));
    vi.stubGlobal("chrome", { runtime: { sendMessage } });
    await expect(session.registerLocalCreator({ ...offer, authentication: "A".repeat(43) })).rejects.toThrow();
    expect(server.creatorRegistries.has(EMAIL)).toBe(false);
    await session.registerLocalCreator(offer);
    expect(server.creatorRegistries.get(EMAIL)?.signers).toEqual([{
      signer_id: signerId, service_id: "ab".repeat(16), public_key: signingKey, revoked: false,
    }]);
    expect(sendMessage).toHaveBeenCalledTimes(1);
    const replacement = await session.prepareLocalPairing(true);
    expect(replacement.code).not.toBe(code);
    await expect(session.prepareLocalPairing()).resolves.toEqual(replacement);
    await session.logout();
  });

  it("確認値のエクスポートは、ローカルの控えと一覧の MAC を検証できた場合だけ行う", async () => {
    server.accountApi = true;
    const { secretKey, vaultId } = await v2Account();
    await addPublicVaultWrap(server, "", EMAIL, PASSWORD, secretKey, vaultId);
    const pin = server.creatorCheckpoints.get(EMAIL)!;
    localStorage.clear();
    const session = await login(secretKey);
    await expect(session.verifiedCreatorCheckpoint()).rejects.toThrow("インポートしてください");
    await session.importCreatorCheckpoint(JSON.stringify(pin));
    await expect(session.verifiedCreatorCheckpoint()).resolves.toEqual(pin);
    server.creatorRegistries.get(EMAIL)!.mac = "invalid";
    await expect(session.verifiedCreatorCheckpoint()).rejects.toThrow("検証できません");
    await session.logout();
  });

  it("初回ペアリングの確認をやり直しても、同じ封印済みの下書きを使う", async () => {
    server.accountApi = true;
    const { secretKey } = await v2Account("AAAAAAAAAAAAAAAAAAAAAA");
    const first = await login(secretKey);
    const draft = await first.prepareLocalPairing();
    await expect(first.saveLocalPairing(draft.sealed, "A".repeat(43))).rejects.toThrow();
    await first.logout();
    const resumed = await login(secretKey);
    await expect(resumed.prepareLocalPairing()).resolves.toEqual(draft);
    await resumed.logout();
  });

  it("確認値のエクスポートで署名鍵の失効を確認したら、Vault の平文を破棄する", async () => {
    server.accountApi = true;
    const { secretKey, vaultId, itemId } = await v2Account();
    const revocations: CreatorRegistry[] = [];
    await addPublicVaultWrap(server, "", EMAIL, PASSWORD, secretKey, vaultId, revocations);
    const session = await login(secretKey);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    server.creatorRegistries.set(EMAIL, revocations[0]!);
    await expect(session.verifiedCreatorCheckpoint()).resolves.toMatchObject({ version: 2 });
    expect(session.item(vaultId, itemId)?.payload).toBeNull();
    await session.logout();
  });

  it("差分同期の公開鍵ラップを開き、別アカウント・別世代・不正な MAC は拒否する", async () => {
    server.accountApi = true;
    const { secretKey, vaultId, itemId } = await v2Account();
    const state = await addPublicVaultWrap(server, "", EMAIL, PASSWORD, secretKey, vaultId);
    const valid = await login(secretKey);
    expect(valid.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    await valid.logout();

    const vault = server.vaults.get(vaultId)!;
    vault.recipient_key_generation = 2;
    const wrongGeneration = await login(secretKey);
    expect(wrongGeneration.item(vaultId, itemId)?.payload).toBeNull();
    await wrongGeneration.logout();
    vault.recipient_key_generation = 1;

    for (const wrong of [
      { ...state, account_id: "other-account" },
      { ...state, key: { ...state.key!, public_key_mac: "wrong-mac" } },
    ]) {
      server.accountEncryption.set(EMAIL, wrong);
      const rejected = await login(secretKey);
      expect(rejected.item(vaultId, itemId)?.payload).toBeNull();
      await rejected.logout();
    }
  });

  it("署名の無い公開鍵ラップを採用しない", async () => {
    server.accountApi = true;
    const { secretKey, vaultId, itemId } = await v2Account();
    await addPublicVaultWrap(server, "", EMAIL, PASSWORD, secretKey, vaultId);
    const vault = server.vaults.get(vaultId)!;
    vault.wrapped_key = vault.wrapped_key.split(":").slice(5).join(":");
    const session = await login(secretKey);
    expect(session.item(vaultId, itemId)?.payload).toBeNull();
    await session.logout();
  });

  it("新しい確認値のインポート後、同期が失敗しても旧一覧の平文を破棄する", async () => {
    server.accountApi = true;
    const { secretKey, vaultId, itemId } = await v2Account();
    await addPublicVaultWrap(server, "", EMAIL, PASSWORD, secretKey, vaultId);
    const api = new ApiClient();
    const session = await VaultSession.login(api, EMAIL, PASSWORD, secretKey);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    const pin = server.creatorCheckpoints.get(EMAIL)!;
    vi.spyOn(api, "creatorRegistry").mockRejectedValueOnce(new Error("temporary"));
    await expect(session.importCreatorCheckpoint(JSON.stringify({ ...pin, version: 2 }))).rejects.toThrow("temporary");
    expect(session.item(vaultId, itemId)?.payload).toBeNull();
    await session.logout();
  });

  it("公開鍵レコード取得が一時的に失敗したページを次の同期で再試行する", async () => {
    server.accountApi = true;
    const { secretKey, vaultId, itemId } = await v2Account();
    const api = new ApiClient();
    const session = await VaultSession.login(api, EMAIL, PASSWORD, secretKey);
    await addPublicVaultWrap(server, "", EMAIL, PASSWORD, secretKey, vaultId);
    const vault = server.vaults.get(vaultId)!;
    vault.sync_cursor = ++server.seq;
    const newCursor = vault.sync_cursor;
    const read = vi.spyOn(api, "accountEncryptionKey").mockRejectedValueOnce(new Error("temporary"));
    await expect(session.sync()).rejects.toThrow("temporary");
    await session.sync();
    expect(read).toHaveBeenCalledTimes(2);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    const syncRequests = server.requests.filter((r) => r.path.startsWith("/api/v1/sync?"));
    // 鍵レコードの再試行だけでなく、まだ適用していないページから同期する。
    expect(syncRequests.at(-1)?.path).toBe(syncRequests.at(-2)?.path);
    const retryUrl = new URL(syncRequests.at(-1)!.path, "https://example.com");
    expect(retryUrl.searchParams.get("since")).not.toBe(String(newCursor));
    await session.logout();
  });

  it("Vault の作成とローテーションの開始に、版 2 と Account Key の ID を付け、世代は付けない", async () => {
    const { secretKey, vaultId, itemId, accountKeyId } = await v2Account();
    const session = await login(secretKey);

    const created = await session.createVault("新しい Vault");
    const create = posts("/vaults").at(-1)!.body as Record<string, unknown>;
    expect(create).toMatchObject({ key_hierarchy: 2, account_key_id: accountKeyId });
    expect(create).not.toHaveProperty("master_key_generation");
    await session.createItem(created, payload("作った", "made-1"));

    await session.rotateVaultKey(vaultId);
    const begin = posts(`/vaults/${vaultId}/rotation`).at(-1)!.body as Record<string, unknown>;
    expect(begin).toMatchObject({ key_hierarchy: 2, account_key_id: accountKeyId, key_epoch: 2 });
    expect(begin).not.toHaveProperty("master_key_generation");
    expect(server.vaults.get(vaultId)!.key_epoch).toBe(2);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");

    // 新しくログインし直しても、作った Vault とローテーションした Vault を開ける。
    const again = await login(secretKey);
    expect(again.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    expect(again.getSnapshot().items.map((i) => i.payload?.title).sort()).toEqual(["GitHub", "作った"]);
  });

  it("ロックの解除で、Account Key を開き直して Vault を開く", async () => {
    const { secretKey, vaultId, itemId } = await v2Account();
    const session = await login(secretKey);
    session.lock();
    expect(session.getSnapshot().items).toEqual([]);
    await expect(session.unlock("wrong password", secretKey)).rejects.toBeInstanceOf(UserError);
    await session.unlock(PASSWORD, secretKey);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
  });

  it("ロックの解除で、サーバが版 1 に戻した・Account Key の ID を変えた応答は断る", async () => {
    const { secretKey, accountKeyId } = await v2Account();
    const session = await login(secretKey);
    session.lock();
    const user = server.user(EMAIL);
    const saved = { keyHierarchy: user.keyHierarchy, accountKeyId: user.accountKeyId, wrappedAccountKey: user.wrappedAccountKey };
    Object.assign(user, { keyHierarchy: 1, accountKeyId: null, wrappedAccountKey: null });
    await expect(session.unlock(PASSWORD, secretKey)).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
    Object.assign(user, { ...saved, accountKeyId: "0".repeat(32) });
    await expect(session.unlock(PASSWORD, secretKey)).rejects.toThrow(KEY_SETTINGS_ROLLED_BACK);
    Object.assign(user, saved);
    expect(user.accountKeyId).toBe(accountKeyId);
    await session.unlock(PASSWORD, secretKey);
    expect(session.getSnapshot().vaults.map((v) => v.meta?.name)).toEqual(["開発"]);
  });

  it("第 2 段の自動の切り替えでは、Vault のラップを送らず、新しい Master Key で包んだ Account Key を送る", async () => {
    const { secretKey, vaultId, itemId, accountKeyId } = await v2Account();
    const wrappedBefore = server.vaults.get(vaultId)!.wrapped_key;
    const accountBefore = server.user(EMAIL).wrappedAccountKey;
    server.kdfTarget = HIGHER;

    const session = await login(secretKey);
    const sent = posts("/account/master-kdf");
    expect(sent).toHaveLength(1);
    const body = sent[0]!.body as Record<string, unknown>;
    expect(body).toMatchObject({ expected_generation: 2, vaults: [], key_hierarchy: 2, account_key_id: accountKeyId });
    expect((body.master_kdf as MasterKdf).memory_kib).toBe(HIGHER.memory_kib);
    expect(typeof body.wrapped_account_key).toBe("string");
    expect(body.wrapped_account_key).not.toBe(accountBefore);
    // 預ける API は使わない。Vault のラップは変わらない。
    expect(posts("/account/master-kdf/staged-vaults")).toHaveLength(0);
    expect(server.vaults.get(vaultId)!.wrapped_key).toBe(wrappedBefore);
    expect(server.user(EMAIL)).toMatchObject({ masterGeneration: 3, wrappedAccountKey: body.wrapped_account_key });

    // 切り替えたセッションで、そのまま読み書きできる。
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    await session.createVault("切り替えのあと");
    expect(posts("/vaults").at(-1)!.body).toMatchObject({ key_hierarchy: 2, account_key_id: accountKeyId });
    // 新しい Master Key で、ロックの解除とログインし直しができる。
    session.lock();
    await session.unlock(PASSWORD, secretKey);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    const again = await login(secretKey);
    expect(again.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    expect(posts("/account/master-kdf")).toHaveLength(1);
  });

  it("ほかの端末が第 2 段を切り替えたら、ロックし、ロックの解除で新しい世代の Account Key を開く", async () => {
    const { secretKey, vaultId, itemId } = await v2Account();
    const session = await login(secretKey);
    server.kdfTarget = HIGHER;
    await login(secretKey); // 別の端末が切り替える
    expect(server.user(EMAIL).masterGeneration).toBe(3);

    await session.sync();
    expect(session.locked).toBe(true);
    expect(session.getSnapshot().lockReason).toBe(KEY_SETTINGS_CHANGED);
    await session.unlock(PASSWORD, secretKey);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
  });

  it("ログインの処理のあいだにほかの端末が第 2 段を切り替えたら、ロックせずに新しい世代の Master Key に入れ替える", async () => {
    const { secretKey, vaultId, itemId } = await v2Account();
    const release = server.hold((m, p) => m === "GET" && p === "/api/v1/sync");
    const loggingIn = login(secretKey);
    await vi.waitFor(() => expect(server.requests.some((r) => r.path.startsWith("/api/v1/sync"))).toBe(true));
    server.kdfTarget = HIGHER;
    await login(secretKey); // 別の端末が切り替える
    // ロックしてパスワードで開き直す道（`unlock`）を通らないこと。
    const unlock = vi.spyOn(VaultSession.prototype, "unlock");
    release();
    const session = await loggingIn;
    expect(unlock).not.toHaveBeenCalled();
    unlock.mockRestore();
    expect(session.locked).toBe(false);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    // 追従した世代の Master Key で、版 2 の書き込みが通る。
    await session.createVault("追従のあと");
    expect(server.vaults.size).toBe(2);
    expect(posts("/account/master-kdf")).toHaveLength(1);
  });

  it("版 1 のセッションのあいだにほかの端末が版 2 に切り替えたら、ロックし、ロックの解除で版 2 として開く", async () => {
    server.kdfTarget = TARGET;
    const secretKey = newSecretKey();
    await registerAccount(new ApiClient(), EMAIL, PASSWORD, secretKey);
    const session = await login(secretKey);
    const vaultId = await session.createVault("開発");
    const itemId = await session.createItem(vaultId, payload("GitHub"));
    // 版 1：今どおり世代を付け、版の欄は付けない。
    const v1Create = posts("/vaults").at(-1)!.body as Record<string, unknown>;
    expect(v1Create).toMatchObject({ master_key_generation: 1 });
    expect(v1Create).not.toHaveProperty("key_hierarchy");

    server.keyHierarchyV2 = true;
    const accountKeyId = await upgradeAccountToV2(EMAIL, PASSWORD, secretKey);
    await session.sync();
    expect(session.locked).toBe(true);
    expect(session.getSnapshot().lockReason).toBe(KEY_SETTINGS_CHANGED);
    await session.unlock(PASSWORD, secretKey);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    await session.createVault("版 2 で作る");
    expect(posts("/vaults").at(-1)!.body).toMatchObject({ key_hierarchy: 2, account_key_id: accountKeyId });
  });

  it("版 1 の Vault の作成で版 2 の欄を断られたら（ほかの端末が版 2 にした）、同期で気づいてロックする", async () => {
    server.kdfTarget = TARGET;
    const secretKey = newSecretKey();
    await registerAccount(new ApiClient(), EMAIL, PASSWORD, secretKey);
    const session = await login(secretKey);
    await session.createVault("開発");
    server.keyHierarchyV2 = true;
    await upgradeAccountToV2(EMAIL, PASSWORD, secretKey);
    await expect(session.createVault("断られる")).rejects.toBeInstanceOf(UserError);
    const res = posts("/vaults");
    expect(res.at(-1)!.body).toMatchObject({ master_key_generation: 1 });
    expect(session.locked).toBe(true);
  });

  it("サーバが版 2 なのに Account Key を返さなければ、開かずに断る", async () => {
    const { secretKey } = await v2Account();
    server.user(EMAIL).wrappedAccountKey = null;
    await expect(login(secretKey)).rejects.toThrow(HIERARCHY_UNSUPPORTED);
    // 発行されたセッションは失効させる。
    expect([...server.sessions.values()].filter((s) => !s.revoked && s.scope === null)).toHaveLength(0);
  });

  it("包んだ Account Key を開けなければ（ID が AAD と合わない）、ログインを失敗にする", async () => {
    const { secretKey } = await v2Account();
    server.user(EMAIL).accountKeyId = "0".repeat(32);
    await expect(login(secretKey)).rejects.toBeInstanceOf(UserError);
  });
});

describe("鍵の階層の版 2 のパスワードの変更", () => {
  const NEW_PASSWORD = "another long passphrase";

  it("Vault のラップを送らず、新しい Master Key で包んだ Account Key を送り、新しいパスワードで開ける", async () => {
    const { secretKey, vaultId, itemId, accountKeyId } = await v2Account();
    server.accountApi = true;
    const accept = async () => true;
    const session = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey, undefined, undefined, undefined, accept);
    const before = server.vaults.get(vaultId)!.wrapped_key;
    await session.changePassword(PASSWORD, secretKey, NEW_PASSWORD);
    const sent = posts("/account/password");
    expect(sent).toHaveLength(1);
    const body = sent[0]!.body as Record<string, unknown>;
    expect(body.vaults).toEqual([]);
    expect(body.key_hierarchy).toBe(2);
    expect(body.account_key_id).toBe(accountKeyId);
    expect(typeof body.wrapped_account_key).toBe("string");
    expect(posts("/account/password/staged-vaults")).toHaveLength(0);
    // Vault のラップは変わらない
    expect(server.vaults.get(vaultId)!.wrapped_key).toBe(before);
    expect(server.user(EMAIL)).toMatchObject({ accountKeyId, wrappedAccountKey: body.wrapped_account_key });
    // 同じセッションのまま読め、ロックの解除も新しいパスワードで通る
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    session.lock();
    await expect(session.unlock(PASSWORD, secretKey)).rejects.toBeInstanceOf(UserError);
    await session.unlock(NEW_PASSWORD, secretKey);
    expect(session.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    // 別の端末も新しいパスワードで開ける
    await session.logout();
    const other = await VaultSession.login(new ApiClient(), EMAIL, NEW_PASSWORD, secretKey, undefined, undefined, undefined, accept);
    expect(other.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
  });
});
