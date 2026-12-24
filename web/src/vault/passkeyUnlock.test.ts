/**
 * パスキーの PRF で開く（ADR 0017 の 2・4・5）：有効にする、パスキーだけでログインする、パスキーでロックを
 * 解除する。暗号は本物（serk-wasm）で、認証器（`navigator.credentials.get`）だけを差し替える。
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiClient } from "../api/client";
import { toBase64Url } from "../lib/encoding";
import { FakeServer } from "../test/fakeServer";
import { upgradeAccountToV2 } from "../test/keyHierarchy";
import {
  KEY_SETTINGS_CHANGED,
  PASSKEY_NOT_VERIFIED,
  PRF_NOT_RETURNED,
  PRF_LOGIN_UNOPENED_ENTERED,
  UserError,
  VaultSession,
  newSecretKey,
  registerAccount,
} from "./session";
import { emptyPayload } from "./types";

const EMAIL = "user@example.com";
const PASSWORD = "correct horse battery staple";
const TARGET = { memory_kib: 128, iterations: 1, parallelism: 1 };
const CREDENTIAL_ID = new Uint8Array(16).fill(7);

let server: FakeServer;
/** 認証器が次に返す PRF の値（`null` なら返さない）。 */
let prfValue: number | null;
/** 認証器が返した PRF の値のバッファ（使い終わったら 0 で埋められているか確かめる）。 */
let returned: ArrayBuffer[];

function stubAuthenticator() {
  vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
  Object.defineProperty(navigator, "credentials", {
    configurable: true,
    value: {
      get: vi.fn(async () => {
        const first = prfValue === null ? undefined : new Uint8Array(32).fill(prfValue).buffer;
        if (first) returned.push(first);
        return {
          id: toBase64Url(CREDENTIAL_ID),
          rawId: CREDENTIAL_ID.slice().buffer,
          type: "public-key",
          response: {
            clientDataJSON: new ArrayBuffer(1),
            authenticatorData: new ArrayBuffer(2),
            signature: new ArrayBuffer(3),
            userHandle: new ArrayBuffer(4),
          },
          getClientExtensionResults: () => (first ? { prf: { results: { first } } } : {}),
        };
      }),
    },
  });
}

beforeEach(() => {
  localStorage.clear();
  server = new FakeServer();
  server.install();
  prfValue = 9;
  returned = [];
  stubAuthenticator();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

/** 版 2 のアカウントに Vault とアイテムを作り、パスワードでログインしたセッションを返す。 */
async function v2Session(): Promise<{ secretKey: string; session: VaultSession; vaultId: string; itemId: string }> {
  server.kdfTarget = TARGET;
  const secretKey = newSecretKey();
  await registerAccount(new ApiClient(), EMAIL, PASSWORD, secretKey);
  let session = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
  const vaultId = await session.createVault("開発");
  const itemId = await session.createItem(vaultId, { ...emptyPayload(), title: "GitHub" });
  await session.logout();
  // 版 2 への切り替えを受け付けるサーバにしてから、別の端末で切り替える（WebUI は版 1 のあいだ切り替えない）。
  server.keyHierarchyV2 = true;
  await upgradeAccountToV2(EMAIL, PASSWORD, secretKey);
  session = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
  return { secretKey, session, vaultId, itemId };
}

const posts = (path: string) => server.requests.filter((r) => r.method === "POST" && r.path === `/api/v1${path}`);

describe("パスキーの PRF で開く", () => {
  it("有効にしたパスキーだけでログインし、Vault を開く。PRF の値はサーバに送らず、使ったら 0 で埋める", async () => {
    server.accountApi = true;
    const { secretKey, session, vaultId, itemId } = await v2Session();
    expect(session.hasAccountKey).toBe(true);
    await session.enablePasskeyUnlock(1, secretKey, null);
    const put = server.requests.find((r) => r.method === "PUT" && r.path.endsWith("/prf"))!.body as Record<string, unknown>;
    expect(put.account_key_id).toBe(server.user(EMAIL).accountKeyId);
    expect(server.prfWraps.get(EMAIL)?.credentialId).toBe(toBase64Url(CREDENTIAL_ID));
    await session.logout();
    server.accountEncryption.delete(EMAIL);

    const ask = vi.fn(async () => secretKey);
    const unlocked = await VaultSession.loginWithPasskey(new ApiClient(), ask);
    expect(ask).toHaveBeenCalledWith(EMAIL);
    expect(unlocked.isPasskeySession).toBe(true);
    expect(unlocked.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    const key = server.accountEncryption.get(EMAIL)?.key;
    expect(key).toMatchObject({ account_key_id: server.user(EMAIL).accountKeyId, generation: 1 });
    const keyPut = server.requests.filter((r) => r.method === "PUT" && r.path.endsWith("/account/encryption-key")).at(-1);
    expect(keyPut?.body).toEqual({ key });

    // PRF の値（0x09 の並び）も PRF を表す鍵も、どの本文にも入らない。
    const prfText = toBase64Url(new Uint8Array(32).fill(9));
    const all = JSON.stringify(server.requests.map((r) => r.body));
    expect(all).not.toContain(prfText);
    expect(all).not.toContain('"prf"');
    expect(all).not.toContain(PASSWORD);
    // Worker へ移した（切り離された）か、0 で埋められている。
    expect(returned.length).toBeGreaterThan(0);
    for (const buffer of returned) {
      expect(buffer.byteLength === 0 || new Uint8Array(buffer).every((b) => b === 0)).toBe(true);
    }
  });

  it("認証器が PRF の値を返さなければ、サーバに送らない", async () => {
    const { secretKey, session } = await v2Session();
    prfValue = null;
    await expect(session.enablePasskeyUnlock(1, secretKey, null)).rejects.toThrow(PRF_NOT_RETURNED);
    expect(server.requests.some((r) => r.method === "PUT")).toBe(false);

    prfValue = 9;
    await session.enablePasskeyUnlock(1, secretKey, null);
    await session.logout();
    prfValue = null;
    await expect(VaultSession.loginWithPasskey(new ApiClient(), async () => secretKey)).rejects.toThrow(
      PRF_NOT_RETURNED,
    );
    expect(posts("/auth/passkey-unlock")).toHaveLength(0);
  });

  it("PRF の値が違えば開けず、受け取ったセッションを失効させる", async () => {
    const { secretKey, session } = await v2Session();
    await session.enablePasskeyUnlock(1, secretKey, null);
    await session.logout();
    prfValue = 3;
    const before = posts("/auth/logout").length;
    await expect(VaultSession.loginWithPasskey(new ApiClient(), async () => secretKey)).rejects.toThrow(PRF_LOGIN_UNOPENED_ENTERED);
    expect(posts("/auth/logout").length).toBe(before + 1);
    // Secret Key を聞かれてキャンセルしても、受け取ったセッションを失効させる。
    prfValue = 9;
    await expect(VaultSession.loginWithPasskey(new ApiClient(), async () => null)).rejects.toBeInstanceOf(UserError);
    expect(posts("/auth/logout").length).toBe(before + 2);
  });

  it("パスキーだけのセッションは、パスキーでもマスターパスワードでもロックを解除できる", async () => {
    const { secretKey, session, vaultId, itemId } = await v2Session();
    await session.enablePasskeyUnlock(1, secretKey, null);
    await session.logout();
    const unlocked = await VaultSession.loginWithPasskey(new ApiClient(), async () => secretKey);

    unlocked.lock();
    expect(unlocked.getSnapshot().items).toEqual([]);
    const challenges = posts("/auth/passkey-unlock/options").length;
    await unlocked.unlockWithPasskey(secretKey);
    expect(unlocked.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    // ロックの解除では、サーバに challenge を取りに行かない。
    expect(posts("/auth/passkey-unlock/options").length).toBe(challenges);

    unlocked.lock();
    await expect(unlocked.unlock("wrong password", secretKey)).rejects.toBeInstanceOf(UserError);
    await unlocked.unlock(PASSWORD, secretKey);
    expect(unlocked.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    // マスターパスワードを確かめたあとは、Auth Key を作れる（認証の設定を変える操作に使う）。
    await expect(unlocked.reauthenticate(PASSWORD, secretKey)).resolves.toBe(server.user(EMAIL).authKey);
  });

  it("ロック解除を無効にしたパスキーでは、このセッションでもロックを解除しない", async () => {
    const { secretKey, session } = await v2Session();
    await session.enablePasskeyUnlock(1, secretKey, null);
    await session.logout();
    const unlocked = await VaultSession.loginWithPasskey(new ApiClient(), async () => secretKey);
    expect(unlocked.canUnlockWithPasskey).toBe(true);
    unlocked.forgetPasskeyUnlock(1);
    expect(unlocked.canUnlockWithPasskey).toBe(false);
    // 認証の設定を変える操作には、今までどおりマスターパスワードを求める。
    expect(unlocked.isPasskeySession).toBe(true);
    unlocked.lock();
    await expect(unlocked.unlockWithPasskey(secretKey)).rejects.toThrow(PRF_NOT_RETURNED);
  });

  it("パスキーだけのセッションでパスワードを変えても、鍵束はそのまま使える", async () => {
    server.accountApi = true;
    const { secretKey, session, vaultId, itemId } = await v2Session();
    await session.enablePasskeyUnlock(1, secretKey, null);
    await session.logout();
    const unlocked = await VaultSession.loginWithPasskey(new ApiClient(), async () => secretKey);
    await unlocked.changePassword(PASSWORD, secretKey, "a brand new passphrase");
    expect(unlocked.locked).toBe(false);
    expect(unlocked.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    unlocked.lock();
    await unlocked.unlock("a brand new passphrase", secretKey);
    expect(unlocked.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
  });

  it("ほかのデバイスが世代だけを進めても、パスキーで開いたセッションは同期を続ける", async () => {
    const { secretKey, session, vaultId, itemId } = await v2Session();
    await session.enablePasskeyUnlock(1, secretKey, null);
    await session.logout();
    const unlocked = await VaultSession.loginWithPasskey(new ApiClient(), async () => secretKey);
    server.user(EMAIL).masterGeneration += 1;
    await unlocked.sync();
    expect(unlocked.locked).toBe(false);
    expect(unlocked.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
  });

  it("サーバがパスキーを確かめられなければ、パスキーを確認できなかったと伝える", async () => {
    const { secretKey, session } = await v2Session();
    await session.enablePasskeyUnlock(1, secretKey, null);
    await session.logout();
    server.prfWraps.clear();
    await expect(VaultSession.loginWithPasskey(new ApiClient(), async () => secretKey)).rejects.toThrow(
      PASSKEY_NOT_VERIFIED,
    );
  });
});

describe("パスキーだけのセッションからのアカウントの鍵の再生成（ADR 0019）", () => {
  it("入力したマスターパスワードと Secret Key から Master Key を導出し、Account Key を開けてから始める", async () => {
    server.accountApi = true;
    const { secretKey, session, vaultId, itemId } = await v2Session();
    await session.enablePasskeyUnlock(1, secretKey, null);
    await session.logout();
    const unlocked = await VaultSession.loginWithPasskey(new ApiClient(), async () => secretKey);
    expect(unlocked.isPasskeySession).toBe(true);

    await expect(unlocked.beginAccountKeyRotation("wrong password", secretKey, [])).rejects.toThrow(
      "マスターパスワードか Secret Key が正しくありません。",
    );
    expect(posts("/account/account-key/rotation")).toHaveLength(0);

    await unlocked.beginAccountKeyRotation(PASSWORD, secretKey, []);
    const pending = server.user(EMAIL).pendingAccountKeyId!;
    expect(pending).toMatch(/^[0-9a-f]{32}$/);
    // サーバは PRF のラップを消すので、手元の PRF のラップでのロック解除もやめる。
    expect(unlocked.canUnlockWithPasskey).toBe(false);
    await unlocked.continueAccountKeyRotation();
    expect(server.user(EMAIL)).toMatchObject({ accountKeyId: pending, pendingAccountKeyId: null });
    expect(unlocked.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
    // パスワードでログインし直しても開ける。
    const again = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
    expect(again.item(vaultId, itemId)?.payload?.title).toBe("GitHub");
  });

  it("開始の応答を待つあいだにロックしても、古いパスキーでのロック解除を残さない", async () => {
    server.accountApi = true;
    const { secretKey, session } = await v2Session();
    await session.enablePasskeyUnlock(1, secretKey, null);
    await session.logout();
    const unlocked = await VaultSession.loginWithPasskey(new ApiClient(), async () => secretKey);
    const release = server.hold((m, p) => m === "POST" && p === "/api/v1/account/account-key/rotation", true);
    const beginning = unlocked.beginAccountKeyRotation(PASSWORD, secretKey, []);
    await vi.waitFor(() => expect(posts("/account/account-key/rotation")).toHaveLength(1));
    unlocked.lock();
    release();
    await expect(beginning).rejects.toThrow("ロックされています。");
    expect(server.user(EMAIL).pendingAccountKeyId).not.toBeNull();
    expect(unlocked.canUnlockWithPasskey).toBe(false);
    await expect(unlocked.unlockWithPasskey(secretKey)).rejects.toThrow(PRF_NOT_RETURNED);
    // マスターパスワードでは開け、作り直しの続きを行える。
    await unlocked.unlock(PASSWORD, secretKey);
    await unlocked.continueAccountKeyRotation();
    expect(server.user(EMAIL).pendingAccountKeyId).toBeNull();
  });

  it("作り直しの途中なら、パスキーでロックを解除しない", async () => {
    const { secretKey, session } = await v2Session();
    await session.enablePasskeyUnlock(1, secretKey, null);
    await session.logout();
    const unlocked = await VaultSession.loginWithPasskey(new ApiClient(), async () => secretKey);
    unlocked.lock();
    // ほかの端末が作り直しを始めた（サーバの保留の欄だけをまねる）。
    Object.assign(server.user(EMAIL), { pendingAccountKeyId: "f".repeat(32), pendingWrappedAccountKey: "x" });
    await expect(unlocked.unlockWithPasskey(secretKey)).rejects.toThrow(KEY_SETTINGS_CHANGED);
    expect(unlocked.locked).toBe(true);
    expect(unlocked.canUnlockWithPasskey).toBe(false);
  });
});

