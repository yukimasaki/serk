import { createHash, randomBytes } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiClient, ApiError, type CreatorRegistry } from "@web/api/client";
import { SERVER_OUTDATED } from "@web/vault/accountRecords";
import { FakeServer } from "@web/test/fakeServer";
import { upgradeAccountToV2 } from "@web/test/keyHierarchy";
import { creatorPinPrefix } from "@web/wasm/creatorPin";
import { addPublicVaultWrap } from "@web/test/publicVault";
import { FakeArea, fakePlatform, type FakePlatform } from "../test/fakeChrome";
import { loginPayload, seedAccount, type Seeded } from "../test/seed";
import { FakeAgent, type FakeAgentState } from "../test/fakeAgent";
import { V2_REPLY_FIELDS, makePublicWrap, serveV2, type FakeAgentV2 } from "../test/fakeAgentV2";
import { fromBase64Url, jsonBytes, toBase64Url } from "@web/lib/encoding";
import { Keyring } from "@web/wasm";
import type { AgentV2Meta } from "./agentLink";
import {
  APPROVAL_EXPIRED,
  APPROVAL_INTERRUPTED,
  APPROVAL_LOST,
  APPROVAL_UNSUPPORTED,
  ACCOUNT_MISMATCH,
  AGENT_DISCONNECTED,
  AGENT_UPDATE_REQUIRED,
  AGENT_HELLO_ONLY,
  AGENT_KEY_STALE,
  AGENT_NO_VAULT,
  AGENT_APPROVAL_NOT_STARTED,
  AGENT_SLOW,
  AGENT_SWITCH_DISCARDED,
  AGENT_UNAVAILABLE,
  AGENT_POLICY_CHANGED,
  Controller,
  CREATOR_PIN_REREGISTER,
  CREATOR_REGISTRY_OLDER,
  FORGET_CHANGED_FAILED,
  LOCKED_AGENT,
  KEY_ROTATED,
  LOCKED_DEVICE,
  LOCKED_IDLE,
  NO_VAULT,
  REVOCATION_MAX_AGE_MS,
  ROLLBACK,
  SCOPE_CHANGE_EXPIRED,
  SCOPE_CHANGE_SIGNED_OUT,
  SELECTING_TIMEOUT_MS,
  SHRINK_RETRY_FAILED,
  SESSION_EXPIRED,
  TOTP_NOT_FOUND,
  VAULT_KEY_REWRAP,
  WRONG_PASSWORD,
  recoveryNotice,
  revokedNotice,
} from "./controller";
import { CLIPBOARD_ACTIVE_RETRIES, CLIPBOARD_ACTIVE_RETRY_MS, CLIPBOARD_CLEAR_MS, CLIPBOARD_GIVE_UP_MS, SESSION_CLIPBOARD } from "./clipboard";
import type { Request, Response } from "./messages";
import { LOCAL_ACCOUNT, LOCAL_REVOCATIONS, SESSION_ACCESS_TOKEN, SESSION_AGENT_APPROVAL, SESSION_LAST_ACTIVE, SESSION_UNLOCK, MAX_HELD_DEPTH, heldAccounts, parseAccount, parseUnlock } from "./storage";

const BASE = "http://127.0.0.1:8080";
const EMAIL = "user@example.com";
/** 常駐エージェントのポリシーで、拡張に出す Vault を許可した相手。 */
const agentPeer = () => ({ origin: BASE, accountId: server.user(EMAIL).accountId });
const PASSWORD = "correct horse battery staple";

let server: FakeServer;
let seeded: Seeded;
let platform: FakePlatform;

beforeEach(async () => {
  server = new FakeServer();
  server.install();
  seeded = await seedAccount(BASE, EMAIL, PASSWORD, [
    { name: "ログイン情報", items: [{ title: "Example", username: "alice", password: "site-password-1" }] },
    { name: "本番の API キー", sensitive: true, items: [{ title: "Prod key", username: "ops", password: "prod-secret-1" }] },
  ]);
  platform = fakePlatform();
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

const loginVault = () => seeded.vaults[0]!;
const secretVault = () => seeded.vaults[1]!;

/** 案内から `View.creatorIssue.kind` への対応。 */
const ISSUE_KIND: Record<string, string> = {
  [CREATOR_PIN_REREGISTER]: "checkpointReregister",
  [CREATOR_REGISTRY_OLDER]: "registryOlder",
  [VAULT_KEY_REWRAP]: "vaultKeyRewrap",
  [ACCOUNT_MISMATCH]: "accountMismatch",
  [AGENT_UPDATE_REQUIRED]: "agentUpdateRequired",
};

async function call(c: Controller, req: Request): Promise<Response> {
  return c.handle(req);
}

function loginRequest(extra: Partial<Extract<Request, { type: "login" }>> = {}): Request {
  return {
    type: "login",
    serverUrl: BASE,
    email: EMAIL,
    password: PASSWORD,
    secretKey: seeded.secretKey,
    storeSecretKey: true,
    reselect: true,
    ...extra,
  };
}

/** ログインして、ログイン情報の Vault だけを選ぶ。 */
async function signIn(c: Controller): Promise<Response> {
  const res = await call(c, loginRequest());
  expect(res.ok).toBe(true);
  return call(c, { type: "select", vaultIds: [loginVault().id] });
}

/** 今の［この端末から削除］の対象を付けて、削除を送る（ポップアップと同じ）。 */
function forgetChanged(c: Controller): Promise<Response> {
  return call(c, { type: "forgetChangedAccount", previousId: c.view().accountChanged?.previousId ?? "" });
}

function stored() {
  return {
    account: parseAccount(platform.local.read(LOCAL_ACCOUNT))!,
    unlock: parseUnlock(platform.session.read(SESSION_UNLOCK)),
  };
}

type Sent = { documentId: string; message: { serk: string; password?: string; submit?: boolean } };
function withPages(): Sent[] {
  const sent: Sent[] = [];
  platform.pages = {
    getAllFrames: async () => [{ frameId: 0, parentFrameId: -1, url: "https://example.com/login", documentId: "d0", documentLifecycle: "active" }],
    send: async (_tab, _frame, documentId, message) => {
      sent.push({ documentId, message: { ...message } });
      if (message.serk === "scan") return { origin: "https://example.com", field: { token: "t", destination: "https://example.com/session", explicit: true } };
      if (message.serk === "destination") return { found: true, destination: "https://example.com/session", explicit: true };
      return { result: message.submit ? "submitted" : "filled" };
    },
  };
  return sent;
}

describe("ログインと Vault の選択", () => {
  it("選ぶ画面のあいだだけ全 Vault の名前を出し、選んだ Vault に絞った拡張用のセッションに切り替える", async () => {
    const c = new Controller(platform);
    const login = await call(c, loginRequest());
    expect(login.ok).toBe(true);
    expect(login.view.status).toBe("selecting");
    expect(login.view.candidates.map((v) => v.name).sort()).toEqual(["ログイン情報", "本番の API キー"]);
    // 高機密の印（#125）は、選ぶ画面に出す
    expect(Object.fromEntries(login.view.candidates.map((v) => [v.name, v.sensitive]))).toEqual({
      ログイン情報: false,
      "本番の API キー": true,
    });
    // 選ぶ前は、鍵を保存場所に置かない。
    expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();

    const res = await call(c, { type: "select", vaultIds: [loginVault().id] });
    expect(res.ok).toBe(true);
    expect(res.view.status).toBe("unlocked");
    expect(res.view.vaults).toEqual([{ id: loginVault().id, name: "ログイン情報", sensitive: false, itemCount: 1, state: "ok" }]);
    expect(res.view.items.map((i) => i.title)).toEqual(["Example"]);
    expect(res.view.candidates).toEqual([]);

    // 拡張用のセッションは、選んだ Vault だけを範囲にする。普通のセッションはログアウトした。
    const sessions = [...server.sessions.values()].filter((s) => s.email === EMAIL);
    const ext = sessions.filter((s) => s.scope !== null);
    expect(ext).toHaveLength(1);
    expect(ext[0]!.scope).toEqual([loginVault().id]);
    expect(sessions.filter((s) => s.scope === null && !s.revoked)).toHaveLength(1); // seed の「別の端末」だけ

    // 鍵束に残すのは選んだ Vault の鍵だけ。
    expect(c.holdsVaultKey(loginVault().id)).toBe(true);
    expect(c.holdsVaultKey(secretVault().id)).toBe(false);
    // 置いたもの：選んだ Vault の鍵だけ。ID だけを local に置き、名前は置かない。
    const { account, unlock } = stored();
    expect(Object.keys(unlock!.vaultKeys)).toEqual([loginVault().id]);
    expect(account.vaultIds).toEqual([loginVault().id]);
    expect(JSON.stringify(account)).not.toContain("ログイン情報");
    expect(account.refreshToken).not.toBeNull();
    expect(platform.session.read(SESSION_ACCESS_TOKEN)).toEqual(expect.any(String));

    // 拡張の同期は、すべて範囲の Vault に絞る。
    // （このテストでは、seed の「別の端末」は同期していない。）
    const syncs = server.requests.filter((r) => r.path.startsWith("/api/v1/sync"));
    expect(syncs.length).toBeGreaterThan(0);
    expect(syncs.every((r) => r.path.includes(`vault_ids=${encodeURIComponent(loginVault().id)}`))).toBe(true);
  });

  it("保存場所は、何かを書く前に TRUSTED_CONTEXTS に絞る", async () => {
    const c = new Controller(platform);
    await signIn(c);
    expect(platform.local.accessLevel).toBe("TRUSTED_CONTEXTS");
    expect(platform.session.accessLevel).toBe("TRUSTED_CONTEXTS");
    expect(platform.local.log[0]).toBe("<TRUSTED_CONTEXTS>");
    expect(platform.session.log[0]).toBe("<TRUSTED_CONTEXTS>");
  });

  it("絞れなければ起動せず、何も書かない", async () => {
    platform.local.failAccessLevel = true;
    const c = new Controller(platform);
    const res = await call(c, loginRequest());
    expect(res.ok).toBe(false);
    expect(platform.local.values.size).toBe(0);
    expect(platform.session.values.size).toBe(0);
  });

  it("応答と保存場所に、マスターパスワード・Master Key・アイテムの値を出さない", async () => {
    const c = new Controller(platform);
    const res = await signIn(c);
    const everything = JSON.stringify(res) + JSON.stringify([...platform.local.values]) + JSON.stringify([...platform.session.values]);
    expect(everything).not.toContain(PASSWORD);
    expect(everything).not.toContain("site-password-1");
    expect(everything).not.toContain("prod-secret-1");
  });

  it("「Secret Key を保存しない」を選ぶと置かず、ロックの解除のたびに聞く", async () => {
    const c = new Controller(platform);
    await call(c, loginRequest({ storeSecretKey: false }));
    await call(c, { type: "select", vaultIds: [loginVault().id] });
    expect(stored().account.secretKey).toBeNull();
    await call(c, { type: "lock" });
    const missing = await call(c, { type: "unlock", password: PASSWORD, secretKey: null });
    expect(missing.ok).toBe(false);
    expect(missing.view.secretKeyStored).toBe(false);
    const ok = await call(c, { type: "unlock", password: PASSWORD, secretKey: seeded.secretKey });
    expect(ok.view.status).toBe("unlocked");
  });

  it("選ぶ画面をキャンセルすると、開いた鍵を捨て、普通のセッションをログアウトする", async () => {
    const c = new Controller(platform);
    await call(c, loginRequest());
    const res = await call(c, { type: "cancelSelect" });
    expect(res.view.status).toBe("signedOut");
    const full = [...server.sessions.values()].filter((s) => s.scope === null);
    expect(full.filter((s) => !s.revoked)).toHaveLength(1); // seed の「別の端末」だけ
  });

  it("選ぶ画面は時間が経つと閉じる", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const c = new Controller(platform);
    await call(c, loginRequest());
    expect(c.status()).toBe("selecting");
    await vi.advanceTimersByTimeAsync(SELECTING_TIMEOUT_MS + 1);
    expect(c.status()).toBe("signedOut");
  });

  it("選び直すと、古い拡張用のセッションを失効させ、外した Vault の鍵と平文を捨てる", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const oldId = stored().account.sessionId!;
    const re = await call(c, loginRequest({ secretKey: null }));
    expect(re.view.status).toBe("selecting");
    // 今選んでいる Vault に印を付けて出す。
    expect(re.view.candidates.find((v) => v.id === loginVault().id)?.selected).toBe(true);
    const res = await call(c, { type: "select", vaultIds: [secretVault().id] });
    expect(res.view.items.map((i) => i.title)).toEqual(["Prod key"]);
    // 開いた Vault の画面にも高機密の印を出す（#125）
    expect(res.view.vaults.map((v) => v.sensitive)).toEqual([true]);
    expect(server.sessions.get(oldId)!.revoked).toBe(true);
    const { account, unlock } = stored();
    expect(account.vaultIds).toEqual([secretVault().id]);
    expect(Object.keys(unlock!.vaultKeys)).toEqual([secretVault().id]);
    // 外した Vault の確認済みの基準は残す。
    const known = JSON.parse(String(platform.local.read(`known:${BASE}|${EMAIL}`)));
    expect(Object.keys(known.vaults)).toContain(loginVault().id);
  });

  it("開けない Vault・空の選択は断る", async () => {
    const c = new Controller(platform);
    await call(c, loginRequest());
    expect((await call(c, { type: "select", vaultIds: [] })).ok).toBe(false);
    expect((await call(c, { type: "select", vaultIds: ["unknown"] })).ok).toBe(false);
    expect(c.status()).toBe("selecting");
  });

  it("サーバの URL は https（http は localhost）だけを受け付ける", async () => {
    const c = new Controller(platform);
    const before = server.requests.length;
    const res = await call(c, loginRequest({ serverUrl: "http://serk.example.com" }));
    expect(res.ok).toBe(false);
    expect(server.requests).toHaveLength(before);
  });
});

describe("鍵の置き場と、service worker の再起動", () => {
  it("止められたあと起きると、chrome.storage.session の鍵で解錠したまま戻る", async () => {
    await signIn(new Controller(platform));
    const restarted = new Controller(platform);
    const res = await call(restarted, { type: "getState" });
    expect(res.view.status).toBe("unlocked");
    await vi.waitFor(async () => expect((await call(restarted, { type: "getState" })).view.items.map((i) => i.title)).toEqual(["Example"]));
  });

  it("起きたときにロックの期限が過ぎていれば、鍵を戻さずにロックする", async () => {
    await signIn(new Controller(platform));
    platform.clock.now += 15 * 60 * 1000;
    const restarted = new Controller(platform);
    // 起きたときの処理だけで、鍵を戻さずにロックする。
    await restarted.start();
    expect(restarted.status()).toBe("locked");
    expect(restarted.holdsVaultKey(loginVault().id)).toBe(false);
    const res = await call(restarted, { type: "getState" });
    expect(res.view.status).toBe("locked");
    expect(res.view.notices).toEqual([LOCKED_IDLE]);
    expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
  });

  it("ブラウザを閉じると（session が消える）、次はロックの解除からになる", async () => {
    await signIn(new Controller(platform));
    platform.session.closeBrowser();
    const restarted = new Controller(platform);
    const res = await call(restarted, { type: "getState" });
    expect(res.view.status).toBe("locked");
    const unlocked = await call(restarted, { type: "unlock", password: PASSWORD, secretKey: null });
    expect(unlocked.view.status).toBe("unlocked");
    expect(unlocked.view.items.map((i) => i.title)).toEqual(["Example"]);
  });
});

describe("公開鍵ラップの Vault", () => {
  async function preparePublicVault(revocations?: CreatorRegistry[]) {
    server.accountApi = true;
    server.keyHierarchyV2 = true;
    server.kdfTarget = server.kdf;
    await upgradeAccountToV2(EMAIL, PASSWORD, seeded.secretKey, BASE);
    const state = await addPublicVaultWrap(server, BASE, EMAIL, PASSWORD, seeded.secretKey, loginVault().id, revocations);
    const pin = server.creatorCheckpoints.get(EMAIL)!;
    await platform.local.set({ [creatorPinPrefix(pin.account_id, pin.account_key_id)]: JSON.stringify(pin) });
    return state;
  }

  it("通常セッションで開き、スコープ付きセッションでもロック解除できる", async () => {
    await preparePublicVault();
    const c = new Controller(platform);
    const selected = await signIn(c);
    expect(selected.view.items.map((item) => item.title)).toEqual(["Example"]);
    expect(stored().account.accountEncryption?.key?.wrapped_private_key).toEqual(expect.any(String));
    const reads = () => server.requests.filter((r) => r.path.endsWith("/account/encryption-key")).length;
    expect(reads()).toBe(1);
    await c.lock(null);
    const unlocked = await call(c, { type: "unlock", password: PASSWORD, secretKey: null });
    expect(unlocked.ok).toBe(true);
    expect(unlocked.view.items.map((item) => item.title)).toEqual(["Example"]);
    expect(reads()).toBe(1);

    await c.lock(null);
    server.vaults.get(loginVault().id)!.recipient_key_generation = 2;
    const rejected = await call(c, { type: "unlock", password: PASSWORD, secretKey: null });
    expect(rejected).toMatchObject({ ok: false, error: "ログインし直してください。" });
    expect(c.holdsVaultKey(loginVault().id)).toBe(false);
  });

  it("新しい確認値を取り込んだら、旧一覧で開いた公開鍵ラップを閉じる", async () => {
    await preparePublicVault();
    const c = new Controller(platform);
    expect((await signIn(c)).ok).toBe(true);
    expect(c.holdsVaultKey(loginVault().id)).toBe(true);
    const next = { ...server.creatorCheckpoints.get(EMAIL)!, version: 2 };
    server.creatorCheckpoints.set(EMAIL, next);
    const result = await call(c, { type: "trustCreatorCheckpoint", contents: JSON.stringify(next) });
    expect(result.ok).toBe(true);
    await call(c, { type: "sync" });
    expect(c.holdsVaultKey(loginVault().id)).toBe(false);
    expect(c.view().items).toEqual([]);
  });

  it("鍵レコードの取得に失敗したログインでは選択に進まず、再ログインで開ける", async () => {
    await preparePublicVault();
    const read = vi.spyOn(ApiClient.prototype, "accountEncryptionKey")
      .mockRejectedValueOnce(new ApiError(503, { error: "unavailable" }));
    try {
      const c = new Controller(platform);
      const failed = await call(c, loginRequest());
      expect(failed.ok).toBe(false);
      expect(failed.view.status).not.toBe("selecting");
      const selected = await signIn(c);
      expect(selected.view.items.map((item) => item.title)).toEqual(["Example"]);
    } finally {
      read.mockRestore();
    }
  });

  /** 両方の Vault を選んで開き、拒否した Vault の中身がどこにも出ないことを確かめる。 */
  async function expectRejected(): Promise<void> {
    const c = new Controller(platform);
    const login = await call(c, loginRequest());
    expect(login.view.candidates.map((v) => v.id)).toEqual([secretVault().id]);
    expect((await call(c, { type: "select", vaultIds: [loginVault().id] })).ok).toBe(false);
    const selected = await call(c, { type: "select", vaultIds: [secretVault().id] });
    expect(selected.view.items.map((item) => item.title)).toEqual(["Prod key"]);
    expect(c.holdsVaultKey(loginVault().id)).toBe(false);
    const matches = (await call(c, { type: "candidates", tabId: 1 })).view.matches;
    expect(matches.map((m) => m.title)).toEqual(["Prod key"]);
    expect(JSON.stringify(c.view())).not.toContain("Example");
    await call(c, { type: "logout" });
  }

  it("確認値の無い新しいブラウザでは公開鍵ラップの Vault を開かず、取り込むと開く", async () => {
    await preparePublicVault();
    const pin = server.creatorCheckpoints.get(EMAIL)!;
    await platform.local.remove([creatorPinPrefix(pin.account_id, pin.account_key_id)]);
    withPages();
    await expectRejected();

    const c = new Controller(platform);
    expect((await call(c, { type: "trustCreatorCheckpoint", contents: JSON.stringify(pin) })).ok).toBe(true);
    const opened = await signIn(c);
    expect(opened.view.items.map((item) => item.title)).toEqual(["Example"]);
    const matches = (await call(c, { type: "candidates", tabId: 1 })).view.matches;
    expect(matches.map((m) => m.title)).toEqual(["Example"]);
  });

  it("失効した署名鍵と、合わない署名の Vault は、復号も入力の候補の表示もしない", async () => {
    const revocations: CreatorRegistry[] = [];
    await preparePublicVault(revocations);
    withPages();
    const registry = server.creatorRegistries.get(EMAIL)!;
    const vault = server.vaults.get(loginVault().id)!;
    const signed = vault.wrapped_key;
    const parts = signed.split(":");
    parts[4] = "A".repeat(parts[4]!.length);
    vault.wrapped_key = parts.join(":");
    await expectRejected();

    vault.wrapped_key = signed;
    server.creatorRegistries.set(EMAIL, revocations[0]!);
    await expectRejected();
    // 失効を確かめたあとは、前の一覧を返されても開かない。
    server.creatorRegistries.set(EMAIL, registry);
    await expectRejected();
  });

  it("別アカウントの公開鍵レコードを拒否し、対称ラップの Vault は開く", async () => {
    const state = await preparePublicVault();
    server.accountEncryption.set(EMAIL, { ...state, account_id: "other-account" });
    const c = new Controller(platform);
    const login = await call(c, loginRequest());
    expect(login.view.candidates.find((v) => v.id === loginVault().id)).toBeUndefined();
    expect(login.view.candidates.find((v) => v.id === secretVault().id)?.name).toBe("本番の API キー");
    expect((await call(c, { type: "select", vaultIds: [loginVault().id] })).ok).toBe(false);
  });
});

describe("ロック", () => {
  it("手動でロックすると、鍵と平文を捨て、session の鍵を消す。マスターパスワードで解除できる", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const locked = await call(c, { type: "lock" });
    expect(locked.view.status).toBe("locked");
    expect(locked.view.items).toEqual([]);
    expect(locked.view.vaults).toEqual([]);
    expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
    expect(platform.session.read(SESSION_LAST_ACTIVE)).toBeUndefined();

    const wrong = await call(c, { type: "unlock", password: "wrong", secretKey: null });
    expect(wrong).toMatchObject({ ok: false, error: WRONG_PASSWORD });
    const ok = await call(c, { type: "unlock", password: PASSWORD, secretKey: null });
    expect(ok.view.status).toBe("unlocked");
    expect(ok.view.items.map((i) => i.title)).toEqual(["Example"]);
  });

  it("解錠の途中でトークンが取り替わっても、使用済みのリフレッシュトークンを保存しない", async () => {
    const c = new Controller(platform);
    await signIn(c);
    await call(c, { type: "lock" });
    // アクセストークンの期限切れ
    server.access.clear();
    expect((await call(c, { type: "unlock", password: PASSWORD, secretKey: null })).view.status).toBe("unlocked");
    expect(server.refresh.get(stored().account.refreshToken!)).toBe(true);
  });

  it("操作が無いまま 15 分経つと、定期の確認でロックする。操作すると期限が延びる", async () => {
    const c = new Controller(platform);
    await signIn(c);
    platform.clock.now += 10 * 60 * 1000;
    await call(c, { type: "getState" });
    expect(platform.lockAt).toBe(platform.clock.now + 15 * 60 * 1000);
    platform.clock.now += 10 * 60 * 1000;
    await c.onAlarm();
    expect(c.status()).toBe("unlocked");
    platform.clock.now += 5 * 60 * 1000;
    await c.onAlarm();
    expect(c.status()).toBe("locked");
    expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
  });

  it("自動ロックの時間を変えられる（WebUI と同じ選択肢だけ）", async () => {
    const c = new Controller(platform);
    await signIn(c);
    expect((await call(c, { type: "setAutoLock", minutes: 7 })).ok).toBe(false);
    const res = await call(c, { type: "setAutoLock", minutes: 1 });
    expect(res.view.autoLockMinutes).toBe(1);
    platform.clock.now += 61 * 1000;
    await c.onAlarm();
    expect(c.status()).toBe("locked");
  });

  it("端末がロックされたらロックする", async () => {
    const c = new Controller(platform);
    await signIn(c);
    await c.onDeviceLocked();
    expect(c.status()).toBe("locked");
    expect(c.view().notices).toEqual([LOCKED_DEVICE]);
    expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
  });

  it("解錠のあいだにロックされたら、鍵を保存場所に残さない", async () => {
    const c = new Controller(platform);
    await signIn(c);
    await call(c, { type: "lock" });
    const release = server.hold((m, p) => m === "GET" && p.startsWith("/api/v1/vaults/"));
    const unlocking = call(c, { type: "unlock", password: PASSWORD, secretKey: null });
    await vi.waitFor(() => expect(server.requests.some((r) => r.path.startsWith(`/api/v1/vaults/${loginVault().id}`))).toBe(true));
    await call(c, { type: "lock" });
    release();
    const res = await unlocking;
    expect(res.ok).toBe(false);
    expect(c.status()).toBe("locked");
    expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
  });

  it("鍵を session に書いているあいだにロックされたら、書いた鍵を消す", async () => {
    const c = new Controller(platform);
    await call(c, loginRequest());
    let release = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let entered = false;
    platform.session.beforeSet = async (key) => {
      if (key !== SESSION_UNLOCK) return;
      entered = true;
      await gate;
    };
    const selecting = call(c, { type: "select", vaultIds: [loginVault().id] });
    await vi.waitFor(() => expect(entered).toBe(true));
    const lock = c.lock(null);
    platform.session.beforeSet = null;
    release();
    await Promise.all([selecting, lock]);
    expect(c.status()).toBe("locked");
    expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
  });

  it("ログアウトすると、拡張用のセッションを失効させてアカウントを消す（基準は残す）", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const sessionId = stored().account.sessionId!;
    const res = await call(c, { type: "logout" });
    expect(res.view.status).toBe("signedOut");
    expect(server.sessions.get(sessionId)!.revoked).toBe(true);
    expect(platform.local.read(LOCAL_ACCOUNT)).toBeUndefined();
    expect(platform.local.read(`known:${BASE}|${EMAIL}`)).toBeDefined();
  });
});

describe("同期・鍵の世代・巻き戻し", () => {
  it("別の端末が鍵をローテーションしたら、古い鍵と平文を捨て、解錠し直すと新しい鍵で読める", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const epoch = await seeded.other.rotate(loginVault().id);
    expect(epoch).toBe(2);

    const synced = await call(c, { type: "sync" });
    expect(synced.view.vaults[0]!.state).toBe("needsUnlock");
    expect(synced.view.items).toEqual([]);
    expect(synced.view.notices).toContain(KEY_ROTATED);
    // 古い鍵は session からも消した。
    expect(stored().unlock!.vaultKeys[loginVault().id]).toBeUndefined();

    const res = await call(c, { type: "unlock", password: PASSWORD, secretKey: null });
    expect(res.view.vaults[0]!.state).toBe("ok");
    expect(res.view.items.map((i) => i.title)).toEqual(["Example"]);
    expect(stored().unlock!.vaultKeys[loginVault().id]!.keyEpoch).toBe(2);
  });

  it("確かめた鍵の世代より古いラップ済み鍵をサーバが返したら、使わずに知らせる", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const before = structuredClone(server.vaults.get(loginVault().id)!);
    await seeded.other.rotate(loginVault().id);
    await call(c, { type: "sync" });
    await call(c, { type: "unlock", password: PASSWORD, secretKey: null });
    // サーバが、ローテーションの前の Vault の行（鍵の世代 1）に戻した。
    const seq = ++server.seq;
    server.vaults.set(loginVault().id, { ...before, version: seq, sync_cursor: seq });
    const res = await call(c, { type: "sync" });
    expect(res.view.vaults[0]!.state).toBe("rollback");
    expect(res.view.items).toEqual([]);
    expect(res.view.notices).toContain(ROLLBACK);
    // ロックを解除し直しても、古い鍵は開かない。
    const again = await call(c, { type: "unlock", password: PASSWORD, secretKey: null });
    expect(again.view.vaults[0]!.state).toBe("rollback");
  });

  it("選ぶ画面でも、確かめた鍵の世代より古い Vault は開かずに出さない", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const before = structuredClone(server.vaults.get(loginVault().id)!);
    await seeded.other.rotate(loginVault().id);
    await call(c, { type: "sync" });
    await call(c, { type: "unlock", password: PASSWORD, secretKey: null });
    const seq = ++server.seq;
    server.vaults.set(loginVault().id, { ...before, version: seq, sync_cursor: seq });
    const res = await call(c, loginRequest({ secretKey: null }));
    expect(res.view.candidates.map((v) => v.id)).toEqual([secretVault().id]);
  });

  it("確かめた版番号より古いアイテムをサーバが返したら、候補から外して知らせる", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const itemId = loginVault().items[0]!.id;
    const key = `${loginVault().id}/${itemId}`;
    const old = structuredClone(server.items.get(key)!);
    await seeded.other.updateItem(loginVault().id, itemId, loginPayload("Example（新）", "alice", "site-password-2"));
    expect((await call(c, { type: "sync" })).view.items.map((i) => i.title)).toEqual(["Example（新）"]);
    const seq = ++server.seq;
    server.items.set(key, { ...old, version: seq });
    const res = await call(c, { type: "sync" });
    expect(res.view.items).toEqual([]);
    expect(res.view.notices).toContain(ROLLBACK);
  });

  it("基準はロックとログインし直しをまたいで残る", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const itemId = loginVault().items[0]!.id;
    const key = `${loginVault().id}/${itemId}`;
    const old = structuredClone(server.items.get(key)!);
    await seeded.other.updateItem(loginVault().id, itemId, loginPayload("Example（新）", "alice", "site-password-2"));
    await call(c, { type: "sync" });
    await call(c, { type: "logout" });
    // 別の service worker（ブラウザを開き直した）で、ログインし直す。
    const seq = ++server.seq;
    server.items.set(key, { ...old, version: seq });
    const fresh = new Controller(fakePlatform(platform.local, new FakeArea(), platform.clock));
    await call(fresh, loginRequest());
    const res = await call(fresh, { type: "select", vaultIds: [loginVault().id] });
    expect(res.view.items).toEqual([]);
    expect(res.view.notices).toContain(ROLLBACK);
  });

  it("410 を受けたら全件を取り直す", async () => {
    const c = new Controller(platform);
    await signIn(c);
    await seeded.other.updateItem(loginVault().id, loginVault().items[0]!.id, loginPayload("Example（新）", "alice", "x"));
    server.tombstoneFloor = server.seq + 1;
    const res = await call(c, { type: "sync" });
    expect(res.ok).toBe(true);
    expect(res.view.items.map((i) => i.title)).toEqual(["Example（新）"]);
  });

  it("範囲の Vault が削除されたら、鍵と平文を捨てる", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const v = server.vaults.get(loginVault().id)!;
    await seeded.other.api.deleteVault(v.id, v.version, v.sync_cursor);
    const res = await call(c, { type: "sync" });
    expect(res.view.vaults[0]!.state).toBe("missing");
    expect(res.view.items).toEqual([]);
    expect(stored().unlock!.vaultKeys[loginVault().id]).toBeUndefined();
  });
});

describe("セッションの期限切れ", () => {
  it("拡張用のセッションが失効したらロックし、ログインし直すと選んである Vault で発行し直す", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const oldId = stored().account.sessionId!;
    server.sessions.get(oldId)!.revoked = true;
    const res = await call(c, { type: "sync" });
    expect(res.ok).toBe(false);
    expect(c.status()).toBe("needsLogin");
    expect(c.view().notices).toEqual([SESSION_EXPIRED]);
    expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();

    const again = await call(c, loginRequest({ secretKey: null, reselect: false }));
    expect(again.view.status).toBe("unlocked");
    expect(again.view.items.map((i) => i.title)).toEqual(["Example"]);
    expect(stored().account.sessionId).not.toBe(oldId);
  });
});

describe("ロックとの競合・ログアウト・アカウントの切り替え（レビューの指摘）", () => {
  it("拡張用のセッションの発行を待つあいだにロックされたら、鍵を戻さずにロックのまま、新しいトークンだけを置く", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const oldId = stored().account.sessionId!;
    await call(c, loginRequest({ secretKey: null }));
    const release = server.hold((m, p) => m === "POST" && p === "/api/v1/auth/extension-sessions", true);
    const selecting = call(c, { type: "select", vaultIds: [loginVault().id] });
    await vi.waitFor(() => expect(server.requests.some((r) => r.path === "/api/v1/auth/extension-sessions" && r.body !== undefined && (r.body as { replaces?: string }).replaces === oldId)).toBe(true));
    await c.onDeviceLocked();
    release();
    await selecting;
    expect(c.status()).toBe("locked");
    expect(c.holdsVaultKey(loginVault().id)).toBe(false);
    expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
    // 古いセッションは失効し、新しいセッションのトークンで解錠できる。
    expect(server.sessions.get(oldId)!.revoked).toBe(true);
    expect(stored().account.sessionId).not.toBe(oldId);
    const res = await call(c, { type: "unlock", password: PASSWORD, secretKey: null });
    expect(res.view.items.map((i) => i.title)).toEqual(["Example"]);
  });

  it("service worker が起き直したあと、ロック中にログアウトしても、サーバのセッションを失効させる", async () => {
    await signIn(new Controller(platform));
    const sessionId = stored().account.sessionId!;
    platform.session.closeBrowser();
    const restarted = new Controller(platform);
    expect((await call(restarted, { type: "getState" })).view.status).toBe("locked");
    await call(restarted, { type: "logout" });
    expect(server.sessions.get(sessionId)!.revoked).toBe(true);
    expect(platform.local.read(LOCAL_ACCOUNT)).toBeUndefined();
  });

  it("別のアカウントでログインして選ぶ画面を閉じても、今のアカウントの基準で巻き戻しを検知する", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const itemId = loginVault().items[0]!.id;
    const key = `${loginVault().id}/${itemId}`;
    const old = structuredClone(server.items.get(key)!);
    await seeded.other.updateItem(loginVault().id, itemId, loginPayload("Example（新）", "alice", "x"));
    await call(c, { type: "sync" });
    const b = await seedAccount(BASE, "other@example.com", PASSWORD, [{ name: "B", items: [] }]);
    await call(c, loginRequest({ email: "other@example.com", secretKey: b.secretKey }));
    await call(c, { type: "cancelSelect" });
    const seq = ++server.seq;
    server.items.set(key, { ...old, version: seq });
    const res = await call(c, { type: "sync" });
    expect(res.view.items).toEqual([]);
    expect(res.view.notices).toContain(ROLLBACK);
  });

  it("消して同じ ID で作り直した Vault は、古い削除の記録で捨てない", async () => {
    const v = server.vaults.get(loginVault().id)!;
    await seeded.other.api.deleteVault(v.id, v.version, v.sync_cursor);
    const kr = seeded.other.keyring;
    kr.forget_vault(v.id);
    const wrapped = kr.create_vault_key(v.id);
    const meta = jsonBytes({ name: "作り直した Vault", description: "" });
    const gen = (await seeded.other.api.masterKdf()).master_key_generation;
    await seeded.other.api.createVault({ id: v.id, encrypted_metadata: kr.encrypt_vault_metadata(v.id, meta), wrapped_key: wrapped, master_key_generation: gen });
    const c = new Controller(platform);
    await call(c, loginRequest());
    const res = await call(c, { type: "select", vaultIds: [v.id] });
    expect(res.view.vaults).toEqual([{ id: v.id, name: "作り直した Vault", sensitive: false, itemCount: 0, state: "ok" }]);
    expect(c.holdsVaultKey(v.id)).toBe(true);
    // 全件の同期をやり直しても（解錠し直し）、捨てない。
    await call(c, { type: "lock" });
    const again = await call(c, { type: "unlock", password: PASSWORD, secretKey: null });
    expect(again.view.vaults[0]!.state).toBe("ok");
  });

  it("解錠の途中で端末がロックされたら、その解錠を使わない", async () => {
    const c = new Controller(platform);
    await signIn(c);
    await call(c, { type: "lock" });
    const release = server.hold((m, p) => m === "GET" && p.startsWith("/api/v1/vaults/"));
    const unlocking = call(c, { type: "unlock", password: PASSWORD, secretKey: null });
    await vi.waitFor(() => expect(server.requests.some((r) => r.path.startsWith(`/api/v1/vaults/${loginVault().id}`))).toBe(true));
    await c.onDeviceLocked();
    release();
    expect((await unlocking).ok).toBe(false);
    expect(c.status()).toBe("locked");
    expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
  });

  it("開ける Vault が 1 つも無ければ、解錠にしない", async () => {
    const c = new Controller(platform);
    await signIn(c);
    await call(c, { type: "lock" });
    const v = server.vaults.get(loginVault().id)!;
    await seeded.other.api.deleteVault(v.id, v.version, v.sync_cursor);
    const res = await call(c, { type: "unlock", password: "wrong", secretKey: null });
    expect(res).toMatchObject({ ok: false, error: NO_VAULT });
    expect(c.status()).toBe("locked");
  });

  it("解錠中に選び直し、発行を待つあいだに選ぶ画面を閉じたら、古い範囲の鍵と平文を捨ててロックにする", async () => {
    const c = new Controller(platform);
    await signIn(c);
    await call(c, loginRequest({ secretKey: null }));
    const release = server.hold((m, p) => m === "POST" && p === "/api/v1/auth/extension-sessions", true);
    const issued = () => server.requests.filter((r) => r.path === "/api/v1/auth/extension-sessions").length;
    const before = issued();
    const selecting = call(c, { type: "select", vaultIds: [secretVault().id] });
    await vi.waitFor(() => expect(issued()).toBe(before + 1));
    await call(c, { type: "cancelSelect" });
    release();
    await selecting;
    expect(c.status()).toBe("locked");
    expect(c.holdsVaultKey(loginVault().id)).toBe(false);
    expect(c.view().items).toEqual([]);
    expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
    expect(stored().account.vaultIds).toEqual([secretVault().id]);
    const res = await call(c, { type: "unlock", password: PASSWORD, secretKey: null });
    expect(res.view.items.map((i) => i.title)).toEqual(["Prod key"]);
  });
});

describe("起動の失敗と、届かなかった失効", () => {
  it("起動に失敗していても、端末のロックで chrome.storage.session の鍵を消す", async () => {
    await signIn(new Controller(platform));
    expect(platform.session.read(SESSION_UNLOCK)).toBeDefined();
    const broken = new Controller({ ...platform, loadWasm: () => Promise.reject(new Error("load failed")) });
    expect((await call(broken, { type: "getState" })).ok).toBe(false);
    await broken.onDeviceLocked();
    expect(platform.session.values.size).toBe(0);
    // 次に起きても、鍵は戻らない。
    const restarted = new Controller(platform);
    expect((await call(restarted, { type: "getState" })).view.status).toBe("locked");
  });

  it("ログアウトの失効が届かなければ local に残し、次に起きたときに送り直して消す", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const sessionId = stored().account.sessionId!;
    server.failNext((m, p) => m === "POST" && p === "/api/v1/auth/logout", "network");
    await call(c, { type: "logout" });
    expect(server.sessions.get(sessionId)!.revoked).toBe(false);
    expect(platform.local.read(LOCAL_REVOCATIONS)).toEqual([{ serverUrl: BASE, refreshToken: expect.any(String), addedAt: expect.any(Number) }]);
    expect(platform.local.read(LOCAL_ACCOUNT)).toBeUndefined();

    const restarted = new Controller(platform);
    await call(restarted, { type: "getState" });
    await vi.waitFor(() => expect(server.sessions.get(sessionId)!.revoked).toBe(true));
    await vi.waitFor(() => expect(platform.local.read(LOCAL_REVOCATIONS)).toBeUndefined());
  });

  it("選んだあとの普通のセッションのログアウトが届かなければ、次の同期の前に送り直す", async () => {
    const c = new Controller(platform);
    await call(c, loginRequest());
    const full = [...server.sessions.entries()].filter(([, v]) => v.scope === null && !v.revoked).map(([k]) => k);
    // 選んだ直後の送信と、そのあとの同期の前の送り直しの両方を落とす。
    server.failNext((m, p) => m === "POST" && p === "/api/v1/auth/logout", "network");
    server.failNext((m, p) => m === "POST" && p === "/api/v1/auth/logout", "network");
    await call(c, { type: "select", vaultIds: [loginVault().id] });
    // 普通のセッションのトークンはディスクに置かない（メモリの中だけで送り直す）。
    expect(platform.local.read(LOCAL_REVOCATIONS)).toBeUndefined();
    const ext = stored().account.sessionId!;
    const unrevokedFull = full.filter((id) => !server.sessions.get(id)!.revoked && id !== ext);
    // seed の「別の端末」と、ログアウトが届かなかった拡張の普通のセッション。
    expect(unrevokedFull).toHaveLength(2);
    await call(c, { type: "sync" });
    await vi.waitFor(() => expect(full.filter((id) => !server.sessions.get(id)!.revoked)).toHaveLength(1));
  });

  it("失効させるセッションがもう使えなければ（リフレッシュも 401）、送り直しをやめて消す", async () => {
    await platform.local.set({ [LOCAL_REVOCATIONS]: [{ serverUrl: BASE, refreshToken: "refresh-unknown", addedAt: platform.clock.now }] });
    const c = new Controller(platform);
    await call(c, { type: "getState" });
    await vi.waitFor(() => expect(platform.local.read(LOCAL_REVOCATIONS)).toBeUndefined());
  });

  it("リフレッシュが一時的に失敗（5xx・通信）したら、失効済みとみなさずに残す", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const sessionId = stored().account.sessionId!;
    await platform.session.remove([SESSION_ACCESS_TOKEN]);
    server.failNext((m, p) => m === "POST" && p === "/api/v1/auth/refresh", "server");
    await call(c, { type: "logout" });
    expect(server.sessions.get(sessionId)!.revoked).toBe(false);
    expect(platform.local.read(LOCAL_REVOCATIONS)).toHaveLength(1);
    server.failNext((m, p) => m === "POST" && p === "/api/v1/auth/refresh", "network");
    const second = new Controller(platform);
    await call(second, { type: "getState" });
    await vi.waitFor(() => expect(server.requests.filter((r) => r.path === "/api/v1/auth/refresh").length).toBeGreaterThanOrEqual(2));
    expect(server.sessions.get(sessionId)!.revoked).toBe(false);
    expect(platform.local.read(LOCAL_REVOCATIONS)).toHaveLength(1);
    const third = new Controller(platform);
    await call(third, { type: "getState" });
    await vi.waitFor(() => expect(server.sessions.get(sessionId)!.revoked).toBe(true));
    await vi.waitFor(() => expect(platform.local.read(LOCAL_REVOCATIONS)).toBeUndefined());
  });

  it("リフレッシュだけが通り失効が届かなかったら、送り直しで同じトークンから取り直し、セッションが失効する", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const sessionId = stored().account.sessionId!;
    await platform.session.remove([SESSION_ACCESS_TOKEN]);
    server.failNext((m, p) => m === "POST" && p === "/api/v1/auth/logout", "network");
    await call(c, { type: "logout" });
    expect(server.sessions.get(sessionId)!.revoked).toBe(false);
    const restarted = new Controller(platform);
    await call(restarted, { type: "getState" });
    await vi.waitFor(() => expect(server.sessions.get(sessionId)!.revoked).toBe(true));
    await vi.waitFor(() => expect(platform.local.read(LOCAL_REVOCATIONS)).toBeUndefined());
  });

  it("置いてから 30 日を過ぎた失効のセッションは、送らずに消す", async () => {
    await platform.local.set({ [LOCAL_REVOCATIONS]: [{ serverUrl: BASE, refreshToken: "refresh-old", addedAt: platform.clock.now - REVOCATION_MAX_AGE_MS - 1 }] });
    const c = new Controller(platform);
    await call(c, { type: "getState" });
    await vi.waitFor(() => expect(platform.local.read(LOCAL_REVOCATIONS)).toBeUndefined());
    expect(server.requests.some((r) => r.path === "/api/v1/auth/refresh")).toBe(false);
  });

  it("同じセッションの失効を、送っている最中に 2 か所から送らない", async () => {
    const c = new Controller(platform);
    await call(c, loginRequest());
    const release = server.hold((m, p) => m === "POST" && p === "/api/v1/auth/logout");
    await call(c, { type: "select", vaultIds: [loginVault().id] });
    await call(c, { type: "sync" });
    // 選んだ直後の送信（普通のセッションのアクセストークンでの失効）が止まっているあいだ、同期の前の
    // 送り直しは同じトークンを送らない（送れば、リフレッシュトークンでの取り替えが走る）。
    expect(server.requests.filter((r) => r.path === "/api/v1/auth/logout")).toHaveLength(1);
    expect(server.requests.some((r) => r.path === "/api/v1/auth/refresh")).toBe(false);
    release();
  });
});

describe("候補と入力（ADR 0014 の 4）", () => {
  it("選んだ Vault のログイン情報だけを候補にし、選ぶと値を content script に渡す。応答には値を入れない", async () => {
    const sent = withPages();
    const c = new Controller(platform);
    await signIn(c);
    const res = await call(c, { type: "candidates", tabId: 1 });
    expect(res.view.matches.map((m) => m.title)).toEqual(["Example"]);
    expect(JSON.stringify(res)).not.toContain("site-password-1");
    const filled = await call(c, { type: "fill", candidateId: res.view.matches[0]!.id });
    expect(filled).toMatchObject({ ok: true, done: true });
    expect(JSON.stringify(filled)).not.toContain("site-password-1");
    const fill = sent.find((s) => s.message.serk === "fill")!;
    expect(fill).toMatchObject({ documentId: "d0", message: { password: "site-password-1", submit: true } });
  });

  it("ロックすると候補を捨て、ロック中は候補を出さず、前の候補でも入れない", async () => {
    const sent = withPages();
    const c = new Controller(platform);
    await signIn(c);
    const res = await call(c, { type: "candidates", tabId: 1 });
    const id = res.view.matches[0]!.id;
    await call(c, { type: "lock" });
    expect((await call(c, { type: "candidates", tabId: 1 })).view.matches).toEqual([]);
    expect(await call(c, { type: "fill", candidateId: id })).toMatchObject({ ok: false });
    await call(c, { type: "unlock", password: PASSWORD, secretKey: null });
    expect(await call(c, { type: "fill", candidateId: id })).toMatchObject({ ok: false });
    expect(sent.filter((s) => s.message.serk === "fill")).toEqual([]);
  });

  it("アイテムの「入力のみ」をこの端末に置き、ログアウトで消す", async () => {
    const sent = withPages();
    const c = new Controller(platform);
    await signIn(c);
    const item = loginVault().items[0]!;
    const res = await call(c, { type: "setItemOptions", vaultId: loginVault().id, itemId: item.id, fillOnly: true, hostOnly: false });
    expect(res.view.items.find((i) => i.id === item.id)).toMatchObject({ fillOnly: true, hostOnly: false });
    expect(platform.local.read("itemOptions")).toEqual({ [`${loginVault().id}/${item.id}`]: { fillOnly: true, hostOnly: false } });
    const m = (await call(c, { type: "candidates", tabId: 1 })).view.matches[0]!;
    expect(m.submit).toBe(false);
    await call(c, { type: "fill", candidateId: m.id });
    expect(sent.find((s) => s.message.serk === "fill")?.message.submit).toBe(false);
    // 知らないアイテムには置かない。
    expect(await call(c, { type: "setItemOptions", vaultId: loginVault().id, itemId: "nope", fillOnly: true, hostOnly: true })).toMatchObject({ ok: false });
    await call(c, { type: "logout" });
    expect(platform.local.read("itemOptions")).toBeUndefined();
  });
});

describe("ログイン情報のコピー（#414）", () => {
  it("求めた 1 つの値だけを応答に入れ、表示の状態にはパスワードを入れない", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const target = { vaultId: loginVault().id, itemId: loginVault().items[0]!.id };
    const password = await call(c, { type: "getLoginField", ...target, field: "password" });
    expect(password).toMatchObject({ ok: true, value: "site-password-1" });
    expect(JSON.stringify(password.view)).not.toContain("site-password-1");
    expect(password.view.items.find((i) => i.id === target.itemId)).toMatchObject({ username: "alice", hasPassword: true });
    const username = await call(c, { type: "getLoginField", ...target, field: "username" });
    expect(username).toMatchObject({ ok: true, value: "alice" });
    expect(JSON.stringify(username)).not.toContain("site-password-1");
  });

  it("無いアイテムと、ロック中は断る", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const target = { vaultId: loginVault().id, itemId: loginVault().items[0]!.id };
    expect(await call(c, { type: "getLoginField", ...target, itemId: "missing", field: "password" })).toMatchObject({ ok: false });
    await call(c, { type: "lock" });
    const locked = await call(c, { type: "getLoginField", ...target, field: "password" });
    expect(locked).toMatchObject({ ok: false, error: "ロックされています。" });
    expect(JSON.stringify(locked)).not.toContain("alice");
  });
});

describe("コピーした値を消す（#430）", () => {
  const digest = { salt: "ab".repeat(16), hash: "cd".repeat(32) };
  const other = { salt: "ef".repeat(16), hash: "01".repeat(32) };
  const begin = { type: "clipboard", step: "begin", digest } as const;
  const done = { type: "clipboard", step: "done" } as const;
  const failed = { type: "clipboard", step: "failed" } as const;

  it("30 秒たつまで消さず、service worker が起き直していても消す。保存するのは時刻と照合の値だけ", async () => {
    const c = new Controller(platform);
    await signIn(c);
    await call(c, begin);
    await call(c, done);
    expect(platform.clipboard.at).toBe(platform.clock.now + CLIPBOARD_CLEAR_MS);
    expect(platform.session.read(SESSION_CLIPBOARD)).toEqual({ digest, at: platform.clipboard.at, writing: false, previous: null });
    platform.clock.now += CLIPBOARD_CLEAR_MS - 1;
    await c.onClipboardAlarm();
    expect(platform.clipboard.cleared).toEqual([]);
    platform.clock.now += 1;
    await new Controller(platform).onClipboardAlarm();
    expect(platform.clipboard.cleared).toEqual([[digest]]);
    expect(platform.clipboard.at).toBeNull();
    expect(platform.session.read(SESSION_CLIPBOARD)).toBeUndefined();
    await c.onClipboardAlarm();
  });

  it("続けてコピーしたら、新しいほうの期限で消す。書き込めなかったら、前の期限に戻す", async () => {
    const c = new Controller(platform);
    await signIn(c);
    await call(c, begin);
    await call(c, done);
    const first = platform.clipboard.at!;
    platform.clock.now += 10_000;
    await call(c, begin);
    expect(platform.clipboard.at).toBe(first + 10_000);
    await call(c, failed);
    expect(platform.clipboard.at).toBe(first);
    await call(c, begin);
    await call(c, done);
    platform.clock.now = first;
    await c.onClipboardAlarm();
    expect(platform.clipboard.cleared).toEqual([]);
  });

  it("書き込めたか分からないままポップアップが閉じたら、前のコピーとも比べる", async () => {
    const c = new Controller(platform);
    await signIn(c);
    await call(c, begin);
    await call(c, done);
    await call(c, { ...begin, digest: other });
    platform.clock.now += CLIPBOARD_CLEAR_MS;
    await new Controller(platform).onClipboardAlarm();
    expect(platform.clipboard.cleared).toEqual([[other, digest]]);
    expect(platform.clipboard.at).toBeNull();
  });

  it("何もコピーしていないところで書き込みに失敗したら、消す予定を残さない", async () => {
    const c = new Controller(platform);
    await signIn(c);
    await call(c, begin);
    await call(c, failed);
    expect(platform.clipboard.at).toBeNull();
    await call(c, { type: "lock" });
    await c.onClipboardAlarm();
    expect(platform.clipboard.cleared).toEqual([]);
  });

  it.each([
    ["ロック", (c: Controller) => call(c, { type: "lock" })],
    ["ログアウト", (c: Controller) => call(c, { type: "logout" })],
    ["端末のロック", (c: Controller) => c.onDeviceLocked()],
    ["service worker が起き直したあとの端末のロック", () => new Controller(platform).onDeviceLocked()],
  ])("%sですぐに消す", async (_, act) => {
    const c = new Controller(platform);
    await signIn(c);
    await call(c, begin);
    await call(c, done);
    await act(c);
    await vi.waitFor(() => expect(platform.clipboard.cleared).toEqual([[digest]]));
    await vi.waitFor(() => expect(platform.clipboard.at).toBeNull());
  });

  it("書き込んでいるあいだにロックされたら、書き込みが終わったところで消す", async () => {
    const c = new Controller(platform);
    await signIn(c);
    await call(c, begin);
    await call(c, { type: "lock" });
    // ポップアップが閉じて `done` が届かなくても、期限は残す。
    await vi.waitFor(() => expect(platform.clipboard.at).not.toBeNull());
    const before = platform.clipboard.cleared.length;
    await call(c, done);
    expect(platform.clipboard.cleared).toHaveLength(before + 1);
    expect(platform.clipboard.at).toBeNull();
    // ロック中は、新しいコピーを始めない。
    expect(await call(c, begin)).toMatchObject({ ok: false });
  });

  it("消せなければやり直し、5 分であきらめる", async () => {
    const c = new Controller(platform);
    await signIn(c);
    await call(c, begin);
    await call(c, done);
    platform.clipboard.clearIfMatches = async () => {
      throw new Error("offscreen");
    };
    platform.clock.now += CLIPBOARD_CLEAR_MS;
    await c.onClipboardAlarm();
    expect(platform.session.read(SESSION_CLIPBOARD)).toBeDefined();
    platform.clock.now += CLIPBOARD_GIVE_UP_MS;
    await c.onClipboardAlarm();
    expect(platform.session.read(SESSION_CLIPBOARD)).toBeUndefined();
  });
});

describe("端末のロック中に消せなかった値を、解除のあとに消す（#441）", () => {
  const digest = { salt: "ab".repeat(16), hash: "cd".repeat(32) };
  const begin = { type: "clipboard", step: "begin", digest } as const;
  const done = { type: "clipboard", step: "done" } as const;

  /** `onDeviceLocked` が待たずに始めた消去のキューを、片付けられるまで待つ。 */
  const settle = () => new Promise((r) => setTimeout(r, 0));

  /** 端末のロック中と同じく、クリップボードを読めない状態をまねる。 */
  const failClear = () => {
    platform.clipboard.clearIfMatches = async () => {
      throw new Error("offscreen");
    };
  };
  /** クリップボードが読めるようになった状態に戻す。 */
  const restoreClear = () => {
    platform.clipboard.clearIfMatches = async (digests) => {
      platform.clipboard.cleared.push(digests);
    };
  };

  it("ロック中に失敗しても消す予定が session に残り、解除で消える", async () => {
    const c = new Controller(platform);
    await signIn(c);
    await call(c, begin);
    await call(c, done);
    platform.locked = true;
    failClear();
    await c.onDeviceLocked();
    await settle();
    // `chrome.storage.session.clear()` のあとに、消す予定が書き戻される。
    expect(platform.session.read(SESSION_CLIPBOARD)).toMatchObject({ digest, writing: false, previous: null });
    expect(platform.clipboard.cleared).toEqual([]);
    platform.locked = false;
    restoreClear();
    await c.onDeviceActive();
    expect(platform.clipboard.cleared).toEqual([[digest]]);
    expect(platform.session.read(SESSION_CLIPBOARD)).toBeUndefined();
  });

  it("10 分ロックしてもあきらめず、解除のあとに消える", async () => {
    const c = new Controller(platform);
    await signIn(c);
    await call(c, begin);
    await call(c, done);
    platform.locked = true;
    failClear();
    await c.onDeviceLocked();
    await settle();
    platform.clock.now += 10 * 60 * 1000;
    await c.onClipboardAlarm();
    expect(platform.session.read(SESSION_CLIPBOARD)).toBeDefined();
    expect(platform.clipboard.cleared).toEqual([]);
    platform.locked = false;
    restoreClear();
    await c.onDeviceActive();
    expect(platform.clipboard.cleared).toEqual([[digest]]);
    expect(platform.session.read(SESSION_CLIPBOARD)).toBeUndefined();
  });

  it("service worker が止まって起き直しても、消す予定が残って解除で消える", async () => {
    const c = new Controller(platform);
    await signIn(c);
    await call(c, begin);
    await call(c, done);
    platform.locked = true;
    failClear();
    // 端末のロックを、起き直したあとの service worker で受ける。
    await new Controller(platform).onDeviceLocked();
    await settle();
    expect(platform.session.read(SESSION_CLIPBOARD)).toMatchObject({ digest, writing: false });
    expect(platform.clipboard.cleared).toEqual([]);
    // 解除も、さらに起き直したあとの service worker で受ける。
    platform.locked = false;
    restoreClear();
    await new Controller(platform).onDeviceActive();
    expect(platform.clipboard.cleared).toEqual([[digest]]);
    expect(platform.session.read(SESSION_CLIPBOARD)).toBeUndefined();
  });

  it("解除のあと最初に失敗したら、数秒おきに数回やり直す", async () => {
    const c = new Controller(platform);
    await signIn(c);
    await call(c, begin);
    await call(c, done);
    platform.locked = true;
    failClear();
    await c.onDeviceLocked();
    await settle();
    platform.locked = false;
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    let attempts = 0;
    platform.clipboard.clearIfMatches = async (digests) => {
      attempts += 1;
      if (attempts < 3) throw new Error("offscreen");
      platform.clipboard.cleared.push(digests);
    };
    await c.onDeviceActive();
    expect(attempts).toBe(1);
    await vi.advanceTimersByTimeAsync(CLIPBOARD_ACTIVE_RETRY_MS);
    expect(attempts).toBe(2);
    await vi.advanceTimersByTimeAsync(CLIPBOARD_ACTIVE_RETRY_MS);
    expect(attempts).toBe(3);
    expect(platform.clipboard.cleared).toEqual([[digest]]);
    expect(platform.session.read(SESSION_CLIPBOARD)).toBeUndefined();
    await vi.advanceTimersByTimeAsync(CLIPBOARD_ACTIVE_RETRY_MS * (CLIPBOARD_ACTIVE_RETRIES + 2));
    expect(attempts).toBe(3);
  });

  it("解除のあとのやり直しは数回で止まり、それ以降は定期の確認に任せる", async () => {
    const c = new Controller(platform);
    await signIn(c);
    await call(c, begin);
    await call(c, done);
    platform.locked = true;
    failClear();
    await c.onDeviceLocked();
    await settle();
    platform.locked = false;
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    let attempts = 0;
    platform.clipboard.clearIfMatches = async () => {
      attempts += 1;
      throw new Error("offscreen");
    };
    await c.onDeviceActive();
    await vi.advanceTimersByTimeAsync(CLIPBOARD_ACTIVE_RETRY_MS * (CLIPBOARD_ACTIVE_RETRIES + 3));
    expect(attempts).toBe(CLIPBOARD_ACTIVE_RETRIES + 1);
    expect(platform.session.read(SESSION_CLIPBOARD)).toBeDefined();
  });

  it("ロック中に別のものがコピーされていたら、解除しても残す", async () => {
    const c = new Controller(platform);
    await signIn(c);
    await call(c, begin);
    await call(c, done);
    platform.locked = true;
    failClear();
    await c.onDeviceLocked();
    await settle();
    platform.locked = false;
    // 中身が違うので消さない（"kept"）。
    platform.clipboard.clearIfMatches = async () => undefined;
    await c.onDeviceActive();
    expect(platform.clipboard.cleared).toEqual([]);
    expect(platform.session.read(SESSION_CLIPBOARD)).toBeUndefined();
  });

  it("書き込みの途中でロックし、ポップアップが閉じたままでも、解除のあとに消える", async () => {
    const c = new Controller(platform);
    await signIn(c);
    await call(c, begin);
    platform.locked = true;
    failClear();
    await c.onDeviceLocked();
    await settle();
    expect(platform.session.read(SESSION_CLIPBOARD)).toMatchObject({ digest, writing: true });
    platform.clock.now += CLIPBOARD_CLEAR_MS;
    await c.onClipboardAlarm();
    expect(platform.session.read(SESSION_CLIPBOARD)).toMatchObject({ digest, writing: true });
    expect(platform.clipboard.cleared).toEqual([]);
    platform.locked = false;
    restoreClear();
    await c.onDeviceActive();
    expect(platform.clipboard.cleared).toEqual([[digest]]);
    expect(platform.session.read(SESSION_CLIPBOARD)).toBeUndefined();
  });
});

describe("ワンタイムパスワード（#273）", () => {
  // RFC 6238 の例のセットアップキー（"12345678901234567890" の Base32）。59 秒の時点で 6 桁は 287082。
  const SETUP_KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

  /** ログイン情報の Vault のアイテムに、TOTP のフィールドを足す（別の端末で更新し、ID を返す）。 */
  async function addTotp(): Promise<string> {
    const itemId = loginVault().items[0]!.id;
    const payload = loginPayload("Example", "alice", "site-password-1");
    payload.sections[0]!.fields.push({ name: "otp", value: SETUP_KEY, type: "totp", protected: true });
    await seeded.other.updateItem(loginVault().id, itemId, payload);
    return itemId;
  }

  it("TOTP のフィールドのあるアイテムは hasTotp になり、今のコード・残り秒数・間隔を返す（セットアップキーは返さない）", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const itemId = await addTotp();
    // RFC 6238 の例の時刻（59 秒）。次のコードまでの残りは 1 秒。
    platform.clock.now = 59_000;
    const synced = await call(c, { type: "sync" });
    expect(synced.view.items.find((i) => i.id === itemId)!.hasTotp).toBe(true);

    const res = await call(c, { type: "getTotp", vaultId: loginVault().id, itemId });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.totp).toEqual({ code: "287082", remaining: 1, period: 30 });
    // コードだけを返し、セットアップキーは応答に入れない。
    expect(JSON.stringify(res)).not.toContain("GEZDGNBV");
  });

  it("TOTP のフィールドの無いアイテムは hasTotp が付かず、getTotp でエラーになる", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const itemId = loginVault().items[0]!.id;
    const items = (await call(c, { type: "sync" })).view.items;
    expect(items.find((i) => i.id === itemId)!.hasTotp).toBeUndefined();

    const res = await call(c, { type: "getTotp", vaultId: loginVault().id, itemId });
    expect(res.ok).toBe(false);
    if (res.ok) return;
    expect(res.error).toBe(TOTP_NOT_FOUND);
  });

  it("無いアイテムと、ロック中の getTotp は断る", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const itemId = await addTotp();
    await call(c, { type: "sync" });
    expect(await call(c, { type: "getTotp", vaultId: loginVault().id, itemId: "missing" })).toMatchObject({ ok: false });
    await call(c, { type: "lock" });
    const locked = await call(c, { type: "getTotp", vaultId: loginVault().id, itemId });
    expect(locked.ok).toBe(false);
    if (locked.ok) return;
    expect(locked.error).toBe("ロックされています。");
  });
});

describe("常駐エージェントにつなぐ形（ADR 0014 の 6）", () => {
  // 鍵を求めるにはアカウントの ID が要る（#368）
  beforeEach(() => {
    server.accountApi = true;
  });

  const flush = () => new Promise((r) => setTimeout(r, 0));

  function agentFor(vaultIds: string[]): FakeAgent {
    const agent = new FakeAgent(
      { locked: false, lockEpoch: 1, unlockGeneration: 1, policyVersion: 1, extensionVaults: vaultIds },
      seeded.vaultKeys, agentPeer,
    );
    platform.connectNative = agent.connect;
    return agent;
  }

  /**
   * 形 2（ADR 0014 の 9-2）に対応した常駐サービスとホストのふり（`serveV2`）。
   */
  function agentForV2(vaultIds: string[], formats = [2, 3]): FakeAgentV2 {
    const agent = agentFor(vaultIds);
    return serveV2(agent, platform, { server, baseUrl: BASE, email: EMAIL }, formats);
  }

  async function agentLogin(c: Controller): Promise<Response> {
    const res = await call(c, loginRequest({ reselect: false }));
    expect(res.ok).toBe(true);
    return res;
  }

  it("公開鍵ラップの Vault の範囲は、常駐サービスが形 2 に対応しているかで分ける", async () => {
    server.accountApi = true;
    server.keyHierarchyV2 = true;
    server.kdfTarget = server.kdf;
    await upgradeAccountToV2(EMAIL, PASSWORD, seeded.secretKey, BASE);
    await addPublicVaultWrap(server, BASE, EMAIL, PASSWORD, seeded.secretKey, loginVault().id);

    // 形 1 だけの古い常駐サービス：署名を拡張では検証できない :c: の Vault は範囲に入れない
    agentFor([loginVault().id, secretVault().id]).transferFormats = null;
    const c = new Controller(platform);
    await agentLogin(c);
    expect(stored().account.vaultIds).toEqual([secretVault().id]);

    // 形 2 に対応する常駐サービス：署名を常駐サービスが確かめ、拡張は応答を照合するので、:c: も範囲に入れて開く
    const agent = agentForV2([loginVault().id, secretVault().id]);
    const c2 = new Controller(platform);
    await agentLogin(c2);
    expect(stored().account.vaultIds.sort()).toEqual([loginVault().id, secretVault().id].sort());
    const v2Opened = await call(c2, { type: "unlockAgent" });
    expect(v2Opened.ok).toBe(true);
    expect(agent.received.filter((m) => m.type === "unlock").at(-1)!.v2_vault_ids).toEqual([loginVault().id]);
    expect(c2.holdsVaultKey(loginVault().id)).toBe(true);
    expect(c2.holdsVaultKey(secretVault().id)).toBe(true);
  });

  it("選ぶ画面を出さずに、ポリシーの Vault で拡張用のセッションを発行し、受け取った鍵だけで解錠する", async () => {
    const agent = agentFor([loginVault().id]);
    const c = new Controller(platform);
    const login = await agentLogin(c);
    expect(login.view.status).toBe("locked");
    expect(login.view.agent).toBe("connected");
    expect(login.view.candidates).toEqual([]);
    const { account } = stored();
    expect(account.agent).toBe(true);
    expect(account.secretKey).toBeNull(); // つなぐ形では Secret Key を置かない
    expect(account.vaultIds).toEqual([loginVault().id]);
    const ext = [...server.sessions.values()].filter((s) => s.email === EMAIL && s.scope !== null);
    expect(ext.map((s) => s.scope)).toEqual([[loginVault().id]]);
    // ログインでは Vault の鍵を開かない
    expect(c.holdsVaultKey(loginVault().id)).toBe(false);

    const res = await call(c, { type: "unlockAgent" });
    expect(res.ok).toBe(true);
    expect(res.view.status).toBe("unlocked");
    expect(res.view.vaults).toEqual([{ id: loginVault().id, name: "ログイン情報", sensitive: false, itemCount: 1, state: "ok" }]);
    expect(res.view.items.map((i) => i.title)).toEqual(["Example"]);
    expect(c.holdsVaultKey(secretVault().id)).toBe(false);
    // 受け取った鍵は保存場所に置かない
    expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
    const sent = agent.received.find((m) => m.type === "unlock")!;
    expect(Buffer.from(sent.recipient as string, "base64")).toHaveLength(32);
    expect(sent.request_nonce).toMatch(/^[0-9a-f]{32}$/);
    expect(sent.vaults).toEqual([{ vault_id: loginVault().id, generation: 1, key_epoch: 1 }]);
    // 拡張からはパスワードや鍵を送らない
    expect(JSON.stringify(agent.received)).not.toContain(PASSWORD);
  });

  it("常駐エージェントのロック・ロックや解錠の世代・ポリシーの版が変わったら、確かめずにロックする", async () => {
    const changes: Partial<FakeAgentState>[] = [
      { locked: true, unlockGeneration: null },
      { unlockGeneration: 7 },
      { lockEpoch: 9 },
      { policyVersion: 2 },
    ];
    for (const change of changes) {
      const agent = agentFor([loginVault().id]);
      const c = new Controller(platform);
      await agentLogin(c);
      expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
      agent.set(change);
      await flush();
      const v = (await call(c, { type: "getState" })).view;
      expect(v.status, JSON.stringify(change)).toBe("locked");
      expect(v.notices).toEqual([LOCKED_AGENT]);
      expect(c.holdsVaultKey(loginVault().id)).toBe(false);
    }
  });

  describe("解錠中のポリシーの変更（#420）", () => {
    const settle = async () => {
      for (let i = 0; i < 5; i += 1) await flush();
    };
    const both = () => [loginVault().id, secretVault().id];

    async function unlocked(vaultIds = both()) {
      const agent = agentFor(vaultIds);
      agent.state.unlockSession = "boot-1";
      const c = new Controller(platform);
      await agentLogin(c);
      expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
      return { agent, c };
    }
    const unlocks = (agent: FakeAgent) => agent.received.filter((m) => m.type === "unlock").length;

    it("外れた Vault の鍵と平文だけを捨て、残りの Vault は解錠したまま使える", async () => {
      const { agent, c } = await unlocked();
      expect(c.view().items).toHaveLength(2);
      agent.setPolicy([loginVault().id]);
      // 通信も待ちも挟まずに捨てる
      expect(c.holdsVaultKey(secretVault().id)).toBe(false);
      expect(c.view().items.map((i) => i.vaultId)).toEqual([loginVault().id]);
      expect(c.view().vaults.map((v) => v.id)).toEqual([loginVault().id]);
      await settle();
      expect(c.view()).toMatchObject({ status: "unlocked", notices: [AGENT_POLICY_CHANGED] });
      expect(c.view().scopeChange).toBeUndefined();
      expect(c.holdsVaultKey(loginVault().id)).toBe(true);
      expect((await call(c, { type: "sync" })).view.items.map((i) => i.vaultId)).toEqual([loginVault().id]);

      // 許可が戻っても、鍵は戻らない
      agent.setPolicy(both());
      await settle();
      expect(c.status()).toBe("unlocked");
      expect(c.holdsVaultKey(secretVault().id)).toBe(false);
      expect(unlocks(agent)).toBe(1);
    });

    it("最初の同期のどのページの前で Vault が外れても、その Vault の平文を残さない", async () => {
      server.pageSize = 1;
      // 先のページで届くほうの Vault を外す
      let pages = 1;
      for (let at = 1; at <= pages; at += 1) {
        const agent = agentFor(both());
        agent.state.unlockSession = "boot-1";
        const c = new Controller(platform);
        await agentLogin(c);
        const real = globalThis.fetch;
        let seen = 0;
        vi.stubGlobal("fetch", async (input: string, init?: RequestInit) => {
          if (input.includes("/sync") && ++seen === at) agent.setPolicy([secretVault().id]);
          return real(input, init);
        });
        await call(c, { type: "unlockAgent" });
        await settle();
        expect((await call(c, { type: "sync" })).view.status).toBe("unlocked");
        vi.stubGlobal("fetch", real);
        pages = Math.max(pages, seen > at ? Math.min(seen, server.items.size + server.vaults.size) : pages);
        expect(c.view().items.map((i) => i.vaultId), `${at} ページ目`).toEqual([secretVault().id]);
        await call(c, { type: "logout" });
      }
      expect(pages).toBeGreaterThan(2);
    });

    it("解錠直後の同期の途中で Vault が外れたら、残りの Vault の同期をやり直した結果を返す", async () => {
      for (const type of ["unlockAgent", "sync"] as const) {
        const agent = agentFor(both());
        agent.state.unlockSession = "boot-1";
        const c = new Controller(platform);
        await agentLogin(c);
        if (type === "sync") await call(c, { type: "unlockAgent" });
        const real = globalThis.fetch;
        let changed = false;
        vi.stubGlobal("fetch", async (input: string, init?: RequestInit) => {
          if (input.includes("/sync") && !changed) {
            changed = true;
            agent.setPolicy([loginVault().id]);
          }
          return real(input, init);
        });
        const res = await call(c, { type });
        vi.stubGlobal("fetch", real);
        expect(res, type).toMatchObject({ ok: true, view: { status: "unlocked" } });
        expect(res.view.items.map((i) => i.vaultId), type).toEqual([loginVault().id]);
        await call(c, { type: "logout" });
      }
    });

    it("状態の通知を読めなければ、つなぎを切ってロックする", async () => {
      const bad: Record<string, unknown>[] = [
        { locked: true, unlock_generation: null, unlock_timeout_secs: 0 },
        { unlock_timeout_secs: "900" },
        { policy_version: "2" },
        { transfer_formats: "3" },
      ];
      for (const fields of bad) {
        const { agent, c } = await unlocked();
        agent.emitRaw(fields);
        await settle();
        expect(c.view(), JSON.stringify(fields)).toMatchObject({ status: "locked", agent: "disconnected", notices: [AGENT_DISCONNECTED] });
        expect(c.holdsVaultKey(loginVault().id)).toBe(false);
        // 読める状態に戻れば、解錠し直せる
        expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
      }
    });

    it("一覧が変わらない変更では、何も捨てず、自動ロックの時刻も延ばさない", async () => {
      const { agent, c } = await unlocked();
      const lockAt = platform.lockAt;
      platform.clock.now += 60_000;
      agent.setPolicy(both());
      await settle();
      expect(c.view()).toMatchObject({ status: "unlocked", notices: [] });
      expect(c.view().items).toHaveLength(2);
      expect(platform.lockAt).toBe(lockAt);
      // 続けたあとも、次のロックの通知でロックする
      agent.set({ locked: true, unlockGeneration: null });
      await settle();
      expect(c.view()).toMatchObject({ status: "locked", notices: [LOCKED_AGENT] });
    });

    it("Vault が増えたら、解錠したまま案内を出し、取りやめると消す", async () => {
      const { agent, c } = await unlocked([loginVault().id]);
      agent.setPolicy(both());
      await settle();
      expect(c.view()).toMatchObject({ status: "unlocked", scopeChange: { state: "needed", signsOut: false } });
      expect(c.holdsVaultKey(loginVault().id)).toBe(true);
      const res = await call(c, { type: "scopeChangeCancel" });
      expect(res.view.status).toBe("unlocked");
      expect(res.view.scopeChange).toBeUndefined();
    });

    it("1 つも残らないか、別の相手への許可しか無ければロックする", async () => {
      for (const other of [false, true]) {
        const { agent, c } = await unlocked();
        if (other) agent.others = both().map((vaultId) => ({ vaultId, ...agentPeer(), accountId: "other" }));
        agent.setPolicy([]);
        await settle();
        expect(c.status()).toBe("locked");
        expect(c.holdsVaultKey(loginVault().id)).toBe(false);
      }
    });

    it("解錠が続いていると確かめられなければロックする", async () => {
      const cases: Record<string, Partial<FakeAgentState>> = {
        "番号が無い": { policyVersion: 2, unlockGeneration: 2, unlockSession: undefined },
        "解錠し直した": { policyVersion: 2, unlockGeneration: 2, unlockSession: "boot-2" },
        "ペアリングのやり直し": { unlockGeneration: 2, unlockSession: "boot-2" },
        "再起動して、ほかの値が同じに戻った": { unlockSession: "other-1" },
        "解錠の世代だけが違う": { unlockGeneration: 2 },
        "版が戻った": { policyVersion: 0, unlockGeneration: 2 },
        "途中の版が届かなかった": { policyVersion: 3, unlockGeneration: 3 },
        "ロックの世代が違う": { policyVersion: 2, unlockGeneration: 2, lockEpoch: 2 },
      };
      for (const [name, change] of Object.entries(cases)) {
        const { agent, c } = await unlocked();
        agent.set(change);
        await settle();
        expect(c.status(), name).toBe("locked");
        expect(c.holdsVaultKey(loginVault().id), name).toBe(false);
      }
    });

    it("承認を待っているあいだにポリシーが変わったら、受け取った鍵を使わない", async () => {
      const agent = agentFor(both());
      agent.state.unlockSession = "boot-1";
      const c = new Controller(platform);
      await agentLogin(c);
      // 応答は変更の前の版、届いた状態は変更のあとの版にする
      agent.hold();
      const pending = call(c, { type: "unlockAgent" });
      await settle();
      agent.setPolicy([loginVault().id]);
      agent.state = { ...agent.state, policyVersion: 1, unlockGeneration: 1, extensionVaults: both() };
      agent.release();
      expect((await pending).view.status).toBe("locked");
      expect(c.holdsVaultKey(secretVault().id)).toBe(false);
    });
  });

  it("自動ロックは、常駐エージェントがロックするまでの時間より長いものを選べない。保存した値は残す", async () => {
    await platform.local.set({ settings: { autoLockMinutes: 240 } });
    const agent = agentFor([loginVault().id]);
    const c = new Controller(platform);
    await agentLogin(c);
    // 時間を伝えない古いサービスでは 15 分とみなす
    let v = (await call(c, { type: "unlockAgent" })).view;
    expect(v).toMatchObject({ autoLockMinutes: 15, autoLockChoices: [1, 5, 15] });
    expect(platform.lockAt).toBe(platform.clock.now + 15 * 60 * 1000);
    expect((await call(c, { type: "setAutoLock", minutes: 30 })).ok).toBe(false);
    for (const [secs, minutes, choices] of [[3600, 60, [1, 5, 15, 30, 60]], [600, 10, [1, 5, 10]], [30, 0.5, [0.5]]] as const) {
      agent.unlockTimeoutSecs = secs;
      agent.set({});
      await flush();
      v = c.view();
      expect(v).toMatchObject({ autoLockMinutes: minutes, autoLockChoices: choices });
    }
    expect(platform.local.read("settings")).toEqual({ autoLockMinutes: 240 });
    // 選択肢に無い時間を選んだら、それ以上で最も短い選択肢として保存する。実際に使うのはポリシーの時間
    agent.unlockTimeoutSecs = 600;
    agent.set({});
    await flush();
    v = (await call(c, { type: "setAutoLock", minutes: 10 })).view;
    expect(v.autoLockMinutes).toBe(10);
    expect(platform.local.read("settings")).toEqual({ autoLockMinutes: 15 });
    expect(platform.lockAt).toBe(platform.clock.now + 10 * 60 * 1000);
    await call(c, { type: "setAutoLock", minutes: 5 });
    expect(platform.lockAt).toBe(platform.clock.now + 5 * 60 * 1000);
    // 拡張だけで解錠する形では、保存した値をそのまま使う
    await call(c, { type: "logout" });
    platform.connectNative = undefined;
    expect(c.view()).toMatchObject({ autoLockMinutes: 5, autoLockChoices: [1, 5, 15, 30, 60, 240] });
  });

  it("つなぎが切れたらロックし、つなぎ直しただけでは解錠しない", async () => {
    const agent = agentFor([loginVault().id]);
    const c = new Controller(platform);
    await agentLogin(c);
    await call(c, { type: "unlockAgent" });
    agent.drop();
    await flush();
    let v = (await call(c, { type: "getState" })).view;
    expect(v.status).toBe("locked");
    expect(v.notices).toEqual([AGENT_DISCONNECTED]);
    expect(v.agent).toBe("disconnected");
    // 新しい service worker（つなぎ直し）でも解錠しない。前の形の鍵が session にあっても使わずに消す
    await platform.session.set({ [SESSION_UNLOCK]: { mode: "standalone", vaultKeys: { [loginVault().id]: { key: Array.from(seeded.vaultKeys[loginVault().id]!), keyEpoch: 1 } } } });
    await platform.session.set({ [SESSION_LAST_ACTIVE]: platform.clock.now });
    const c2 = new Controller(platform);
    v = (await call(c2, { type: "getState" })).view;
    expect(v.status).toBe("locked");
    expect(c2.holdsVaultKey(loginVault().id)).toBe(false);
    expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
    await flush();
    expect((await call(c2, { type: "getState" })).view.agent).toBe("connected");
  });

  it("ポリシーで拡張に出す Vault が変わっても、拡張用のセッションを失効させず、マスターパスワードでのログインでも反映できる", async () => {
    const agent = agentFor([loginVault().id]);
    const c = new Controller(platform);
    await agentLogin(c);
    agent.set({ extensionVaults: [loginVault().id, secretVault().id], policyVersion: 2 });
    await flush();
    // 範囲の変更を受け付けないサーバでも、ログアウトさせない
    const res = await call(c, { type: "unlockAgent" });
    expect(res.ok).toBe(false);
    expect(res.view.status).toBe("locked");
    await flush();
    const ext = [...server.sessions.values()].filter((s) => s.email === EMAIL && s.scope !== null);
    expect(ext.every((s) => !s.revoked)).toBe(true);
    // ログインし直すと、新しい範囲で発行し直す
    await agentLogin(c);
    expect(stored().account.vaultIds.sort()).toEqual([loginVault().id, secretVault().id].sort());
  });

  it("常駐エージェントの鍵が古い・その Vault の鍵ではない・承認されなかったときは解錠しない", async () => {
    const agent = agentFor([loginVault().id]);
    const c = new Controller(platform);
    await agentLogin(c);
    agent.keys = new Map();
    let res = await call(c, { type: "unlockAgent" });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error).toBe(AGENT_KEY_STALE);
    agent.keys = new Map(Object.entries(seeded.vaultKeys).map(([id, k]) => [id, new Map([[1, k]])]));
    agent.wrongKey = new Uint8Array(32).fill(7);
    res = await call(c, { type: "unlockAgent" });
    expect(res.ok).toBe(false);
    expect(res.view.status).toBe("locked");
    agent.wrongKey = null;
    agent.deny = { code: "denied", reason: "hello_canceled" };
    res = await call(c, { type: "unlockAgent" });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error).toBe("承認されませんでした。");
    expect(c.holdsVaultKey(loginVault().id)).toBe(false);
  });

  it("つなぐ形では、マスターパスワードでのロックの解除を受け付けない", async () => {
    agentFor([loginVault().id]);
    const c = new Controller(platform);
    await agentLogin(c);
    const res = await call(c, { type: "unlock", password: PASSWORD, secretKey: seeded.secretKey });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error).toBe(AGENT_HELLO_ONLY);
    expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
    // つなぐ形のアカウントに Secret Key が置いてあれば、アカウントとして読まない
    expect(parseAccount({ ...stored().account, secretKey: Array.from(new Uint8Array(16)) })).toBeNull();
  });

  it("確かめた鍵の世代より古い Vault は、常駐エージェントに鍵を求めない", async () => {
    // 拡張だけの形で、ローテーションしたあとの鍵の世代を確かめておく
    const c = new Controller(platform);
    await signIn(c);
    const before = structuredClone(server.vaults.get(loginVault().id)!);
    await seeded.other.rotate(loginVault().id);
    await call(c, { type: "sync" });
    await call(c, { type: "unlock", password: PASSWORD, secretKey: null });
    const seq = ++server.seq;
    server.vaults.set(loginVault().id, { ...before, version: seq, sync_cursor: seq });
    // つなぐ形に切り替えると、サーバが古い鍵の世代を返す
    const agent = agentFor([loginVault().id]);
    await agentLogin(c);
    const res = await call(c, { type: "unlockAgent" });
    expect(res.ok).toBe(false);
    expect(res.view.status).toBe("locked");
    expect(agent.received.filter((m) => m.type === "unlock")).toEqual([]);
  });

  it("承認を待つあいだ、送った公開鍵の指紋を表示に出し、終わったら消す（#135）", async () => {
    const agent = agentFor([loginVault().id]);
    const c = new Controller(platform);
    await agentLogin(c);
    agent.hold();
    const pending = call(c, { type: "unlockAgent" });
    await vi.waitFor(() => expect(agent.received.some((m) => m.type === "unlock")).toBe(true));
    const sent = agent.received.find((m) => m.type === "unlock")!;
    const digest = createHash("sha256").update(Buffer.from(sent.recipient as string, "base64")).digest("hex").slice(0, 16);
    const want = digest.match(/.{4}/g)!.join(" ");
    expect((await call(c, { type: "getState" })).view.agentFingerprint).toBe(want);
    agent.release();
    const res = await pending;
    expect(res.view.status).toBe("unlocked");
    expect(res.view.agentFingerprint).toBeNull();
  });

  it("同期で鍵の世代が替わっても、受け取った鍵を保存場所に置かない", async () => {
    agentFor([loginVault().id, secretVault().id]);
    const c = new Controller(platform);
    await agentLogin(c);
    expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
    await seeded.other.rotate(loginVault().id);
    const res = await call(c, { type: "sync" });
    expect(res.view.vaults.find((v) => v.id === loginVault().id)?.state).toBe("needsUnlock");
    expect(c.holdsVaultKey(secretVault().id)).toBe(true);
    expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
  });

  it("ポリシーにこのアカウントに無い Vault があっても、ログインし直しを繰り返させない", async () => {
    agentFor([loginVault().id, "other-account-vault"]);
    const c = new Controller(platform);
    await agentLogin(c);
    expect(stored().account.vaultIds).toEqual([loginVault().id]);
    const res = await call(c, { type: "unlockAgent" });
    expect(res.ok).toBe(true);
    expect(res.view.status).toBe("unlocked");
  });

  it("ホストの応答が遅ければ、拡張だけの形に落とさずにやり直してもらう", async () => {
    const agent = agentFor([loginVault().id]);
    agent.silent = true;
    const c = new Controller(platform);
    const res = await call(c, loginRequest());
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error).toBe(AGENT_SLOW);
    expect(res.view.status).toBe("signedOut");
  });

  it("利用者のロックと端末のロックは、常駐エージェントにも送る", async () => {
    const agent = agentFor([loginVault().id]);
    const c = new Controller(platform);
    await agentLogin(c);
    await call(c, { type: "unlockAgent" });
    await call(c, { type: "lock" });
    expect(agent.received.filter((m) => m.type === "lock")).toHaveLength(1);
    agent.set({ locked: false, unlockGeneration: 3 });
    await call(c, { type: "unlockAgent" });
    await c.onDeviceLocked();
    expect(agent.received.filter((m) => m.type === "lock")).toHaveLength(2);
  });

  it("常駐エージェントが無いか、拡張に出す Vault を決めていなければ、拡張だけで解錠する形にする", async () => {
    const agent = agentFor([]);
    const c = new Controller(platform);
    const res = await call(c, loginRequest());
    expect(res.view.status).toBe("selecting");
    expect(res.view.agent).toBeNull();
    expect(agent.connected).toBe(false);
    agent.unavailable = true;
    const c2 = new Controller(fakePlatform());
    c2["platform"].connectNative = agent.connect;
    expect((await call(c2, loginRequest())).view.status).toBe("selecting");
  });

  it("形 3 に対応しない常駐サービスには、どの Vault の鍵も求めず、更新を案内する（9-5 #10、#368）", async () => {
    server.accountApi = true;
    for (const formats of [[1, 2], [2], null]) {
      const agent = agentFor([loginVault().id, secretVault().id]);
      agent.transferFormats = formats;
      const c = new Controller(platform);
      await agentLogin(c);
      server.requests.length = 0;
      expect(await call(c, { type: "unlockAgent" })).toMatchObject({ ok: false, error: AGENT_UPDATE_REQUIRED });
      expect(agent.received.filter((m) => m.type === "unlock")).toEqual([]);
      // Vault の行も読まない
      expect(server.requests.filter((r) => r.path.includes("/vaults/"))).toEqual([]);
      expect(c.holdsVaultKey(loginVault().id)).toBe(false);
      expect(c.holdsVaultKey(secretVault().id)).toBe(false);
      await call(c, { type: "logout" });
    }
  });

  it("許可の相手を伝えない常駐エージェントやホストでは、更新を案内して止める（#368）", async () => {
    const agent = agentFor([loginVault().id, secretVault().id]);
    agent.sendsPermissions = false;
    const c = new Controller(platform);
    // 拡張だけで解錠する形にも落とさない
    expect(await call(c, loginRequest({ reselect: false }))).toMatchObject({ ok: false, error: AGENT_UPDATE_REQUIRED });
    await expect(c.startAgentPasskeyLogin(BASE, EMAIL, "test-extension")).rejects.toThrow(AGENT_UPDATE_REQUIRED);
    expect(agent.connected).toBe(false);

    // 解錠中に伝えなくなったらロックする。Vault がすべて外れたとはみなさず、ログインと範囲は残す
    agent.sendsPermissions = true;
    expect((await agentLogin(c)).ok).toBe(true);
    expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
    const before = stored().account;
    agent.sendsPermissions = false;
    agent.set({ policyVersion: 2 });
    await flush();
    expect(c.view().status).toBe("locked");
    expect(c.holdsVaultKey(loginVault().id)).toBe(false);
    agent.received.length = 0;
    expect(await call(c, { type: "unlockAgent" })).toMatchObject({ ok: false, error: AGENT_UPDATE_REQUIRED });
    expect(agent.received).toEqual([]);
    expect(stored().account).toMatchObject({ vaultIds: before.vaultIds, agentScope: before.agentScope, sessionId: before.sessionId });
    expect(stored().account.scopeChange).toBeUndefined();
  });

  it("パスキーでのログインを始められない理由を、許可が無い・つながらない・古い、で分ける（#368）", async () => {
    const agent = agentFor([]);
    agent.others = [{ vaultId: loginVault().id, origin: "https://other.example.com", accountId: agentPeer().accountId }];
    const start = () => new Controller(platform).startAgentPasskeyLogin(BASE, EMAIL, "test-extension");
    await expect(start()).rejects.toThrow(AGENT_NO_VAULT);
    expect(AGENT_NO_VAULT).toContain("serk agent extension-vaults --add <Vault>");
    expect(agent.connected).toBe(false);
    agent.sendsPermissions = false;
    await expect(start()).rejects.toThrow(AGENT_UPDATE_REQUIRED);
    agent.unavailable = true;
    await expect(start()).rejects.toThrow(AGENT_UNAVAILABLE);
  });

  it("別のサーバやアカウントへの許可は、範囲にも変更の案内にも数えない（#368）", async () => {
    const agent = agentFor([loginVault().id]);
    agent.others = [
      { vaultId: secretVault().id, origin: "https://other.example.com", accountId: agentPeer().accountId },
      { vaultId: secretVault().id, origin: BASE, accountId: "acct-other" },
    ];
    const c = new Controller(platform);
    await agentLogin(c);
    expect(stored().account).toMatchObject({ vaultIds: [loginVault().id], agentScope: [loginVault().id] });
    expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
    expect(c.holdsVaultKey(secretVault().id)).toBe(false);

    // 自分の許可が別のアカウントに移ったら、外れたとみなす
    agent.others = [{ vaultId: loginVault().id, origin: BASE, accountId: "acct-other" }];
    agent.set({ extensionVaults: [secretVault().id], policyVersion: 2 });
    await flush();
    expect(c.view().status).toBe("locked");
    expect((await call(c, { type: "getState" })).view.scopeChange).toMatchObject({ state: "needed" });
  });

  it("アカウントの ID を返さない古いサーバでは、どの Vault の鍵も求めず、サーバの版が古いことを知らせる（#368）", async () => {
    server.accountApi = false;
    const agent = agentFor([loginVault().id, secretVault().id]);
    const c = new Controller(platform);
    await agentLogin(c);
    expect(stored().account.accountId ?? null).toBeNull();
    expect(await call(c, { type: "unlockAgent" })).toMatchObject({ ok: false, error: SERVER_OUTDATED });
    expect(agent.received.filter((m) => m.type === "unlock")).toEqual([]);
    expect(c.holdsVaultKey(loginVault().id)).toBe(false);
  });

  it("鍵を求めるときに、ログイン中のアカウントの origin とアカウント ID を送り、形 3 をその値で開く（#368）", async () => {
    server.accountApi = true;
    const agent = agentFor([loginVault().id]);
    const c = new Controller(platform);
    await agentLogin(c);
    const spy = vi.spyOn(Keyring.prototype, "import_transferred_v3");
    try {
      expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
      expect(spy.mock.calls[0]!.slice(5, 7)).toEqual([new URL(BASE).origin, server.user(EMAIL).accountId]);
    } finally {
      spy.mockRestore();
    }
    expect(agent.received.filter((m) => m.type === "unlock")).toMatchObject([
      { origin: new URL(BASE).origin, account_id: server.user(EMAIL).accountId },
    ]);
  });

  it("形 2 に対応する常駐サービスには :c: の Vault を形 2 で求め、9-2 の照合が 1 つでも外れたら開かない", async () => {
    server.accountApi = true;
    const agent = agentForV2([loginVault().id, secretVault().id]);
    const c = new Controller(platform);
    await agentLogin(c);
    makePublicWrap(server, EMAIL, loginVault().id);

    const res = await call(c, { type: "unlockAgent" });
    expect(res.ok).toBe(true);
    expect(agent.received.filter((m) => m.type === "unlock").at(-1)!.v2_vault_ids).toEqual([loginVault().id]);
    expect(res.view.vaults.find((v) => v.id === loginVault().id)?.state).toBe("ok");
    expect(c.holdsVaultKey(loginVault().id)).toBe(true);
    expect(res.view.items.map((i) => i.title).sort()).toEqual(["Example", "Prod key"]);

    // 応答の値だけを 1 つずつ変える（包みは正しいので、照合が無ければ開けてしまう）。
    // 外れた項目の分類で、利用者への案内が変わる（ADR 0014 の 9-2）。
    const notice: Record<keyof AgentV2Meta, string> = {
      origin: ACCOUNT_MISMATCH,
      accountId: ACCOUNT_MISMATCH,
      accountKeyId: VAULT_KEY_REWRAP,
      recipientKeyId: VAULT_KEY_REWRAP,
      recipientKeyEpoch: VAULT_KEY_REWRAP,
      signingKeyId: VAULT_KEY_REWRAP,
      wrappedKeySha256: VAULT_KEY_REWRAP,
      // 応答の版を上げるので、サーバの一覧のほうが古い。同じ版で中身が違うときも、登録し直しは通らない
      registryVersion: CREATOR_REGISTRY_OLDER,
      registryDigest: CREATOR_REGISTRY_OLDER,
    };
    for (const [key] of V2_REPLY_FIELDS) {
      agent.tamper = key;
      const rejected = await call(c, { type: "unlockAgent" });
      expect(rejected.ok, key).toBe(true);
      expect(c.holdsVaultKey(loginVault().id), key).toBe(false);
      expect(rejected.view.vaults.find((v) => v.id === loginVault().id)?.state, key).toBe("needsUnlock");
      expect(rejected.view.notices, key).toContain(notice[key]);
      expect(rejected.view.creatorIssue, key).toMatchObject({
        kind: ISSUE_KIND[notice[key]],
        vaultIds: [loginVault().id],
        remainingUnverified: 0,
      });
      expect(c.holdsVaultKey(secretVault().id), key).toBe(true);
    }
    agent.tamper = null;
    expect((await call(c, { type: "unlockAgent" })).ok).toBe(true);
    expect(c.holdsVaultKey(loginVault().id)).toBe(true);
  });

  it("形 2 の記録が無いときは、一覧の変化に合わせて再保存かチェックポイントの再登録を案内する", async () => {
    server.accountApi = true;
    const agent = agentForV2([loginVault().id]);
    const c = new Controller(platform);
    await agentLogin(c);
    makePublicWrap(server, EMAIL, loginVault().id);
    expect((await call(c, { type: "unlockAgent" })).ok).toBe(true);

    agent.missingV2 = true;
    // 一覧が同じなら、記録が無いとして鍵の再保存を案内する
    const missing = await call(c, { type: "unlockAgent" });
    expect(missing.ok).toBe(false);
    expect(missing.view.notices).toContain(VAULT_KEY_REWRAP);
    expect(missing.view.notices).toContain(AGENT_KEY_STALE);
    expect(missing.view.creatorIssue).toMatchObject({ kind: "vaultKeyRewrap", vaultIds: [loginVault().id] });

    // 一覧の版が進んで署名鍵の状態を確認し直す必要があるときは、チェックポイントの再登録を案内する
    const pin = server.creatorCheckpoints.get(EMAIL)!;
    const newer = { ...pin, version: pin.version + 1, digest: toBase64Url(randomBytes(32)) };
    const controller = c as unknown as { api: ApiClient };
    vi.spyOn(controller.api, "creatorCheckpoint").mockResolvedValue(newer);
    const older = await call(c, { type: "unlockAgent" });
    vi.restoreAllMocks();
    expect(older.ok).toBe(false);
    expect(older.view.notices).toContain(CREATOR_PIN_REREGISTER);
    expect(older.view.notices).not.toContain(VAULT_KEY_REWRAP);
    expect(older.view.creatorIssue).toMatchObject({ kind: "checkpointReregister", vaultIds: [loginVault().id] });
  });

  it("形 2 の AAD には、常駐側の応答値ではなく拡張が独立に得た値を渡す（F1）", async () => {
    server.accountApi = true;
    agentForV2([loginVault().id, secretVault().id]);
    const c = new Controller(platform);
    await agentLogin(c);
    makePublicWrap(server, EMAIL, loginVault().id);
    const spy = vi.spyOn(Keyring.prototype, "import_transferred_v2");
    let args: Parameters<Keyring["import_transferred_v2"]> | undefined;
    try {
      expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
      expect(spy).toHaveBeenCalledTimes(1);
      args = spy.mock.calls[0];
    } finally {
      spy.mockRestore();
    }
    expect(args).toBeDefined();
    const a = args!;
    const vault = server.vaults.get(loginVault().id)!;
    const pin = server.creatorCheckpoints.get(EMAIL)!;
    // サーバの行・ラップ・確認値から独立に組み立てた値（常駐側の応答の値ではない）。
    expect(a[1]).toBe(loginVault().id);
    expect(a[5]).toBe(new URL(BASE).origin);
    expect(a[6]).toBe(server.user(EMAIL).accountId);
    expect(a[7]).toBe(vault.account_key_id);
    expect(a[8]).toBe(vault.recipient_key_id);
    expect(a[9]).toBe(BigInt(vault.recipient_key_generation!));
    expect(a[10]).toBe(vault.wrapped_key.split(":")[3]);
    // ダイジェストは常駐側の応答の base64url の文字列ではなく、拡張が計算したバイト列。
    expect(a[11]).toBeInstanceOf(Uint8Array);
    expect(Buffer.from(a[11]).toString("hex")).toBe(createHash("sha256").update(vault.wrapped_key).digest("hex"));
    expect(a[12]).toBe(BigInt(pin.version));
    expect(a[13]).toEqual(fromBase64Url(pin.digest));
  });

  it("サーバの署名鍵の一覧が常駐サービスの控えより新しければ登録し直しを、古ければ管理者への連絡を案内する（#361）", async () => {
    server.accountApi = true;
    agentForV2([loginVault().id]);
    const c = new Controller(platform);
    await agentLogin(c);
    makePublicWrap(server, EMAIL, loginVault().id);
    server.creatorCheckpoints.set(EMAIL, { ...server.creatorCheckpoints.get(EMAIL)!, version: 5 });
    // 常駐サービスの控えは版 5 のまま、拡張が読むサーバの確認値だけを変える
    const handle = globalThis.fetch;
    let served = 5;
    vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
      if (!url.endsWith("/account/creator-keys/checkpoint")) return handle(url, init);
      const pin = { ...server.creatorCheckpoints.get(EMAIL)!, version: served, digest: toBase64Url(randomBytes(32)) };
      return new Response(JSON.stringify(pin), { headers: { "content-type": "application/json" } });
    });
    for (const [version, shown, hidden] of [[6, CREATOR_PIN_REREGISTER, CREATOR_REGISTRY_OLDER], [4, CREATOR_REGISTRY_OLDER, CREATOR_PIN_REREGISTER]] as const) {
      served = version;
      const res = await call(c, { type: "unlockAgent" });
      expect(res, String(version)).toMatchObject({ ok: false, error: NO_VAULT });
      expect(res.view.notices, String(version)).toContain(shown);
      expect(res.view.notices, String(version)).not.toContain(hidden);
      expect(res.view.creatorIssue, String(version)).toMatchObject({
        kind: ISSUE_KIND[shown],
        vaultIds: [loginVault().id],
      });
      expect(c.holdsVaultKey(loginVault().id), String(version)).toBe(false);
    }
  });

  it("署名の鍵の一覧の確認値が取れなければ、形 2 の鍵を求めず、確認値の登録し直しを案内する", async () => {
    server.accountApi = true;
    const agent = agentForV2([loginVault().id, secretVault().id]);
    const c = new Controller(platform);
    await agentLogin(c);
    makePublicWrap(server, EMAIL, loginVault().id);
    server.creatorCheckpoints.delete(EMAIL);
    const res = await call(c, { type: "unlockAgent" });
    expect(res.ok).toBe(true);
    // 照合できない鍵は求めない
    expect(agent.received.filter((m) => m.type === "unlock").at(-1)!.v2_vault_ids).toBeUndefined();
    expect(res.view.vaults.find((v) => v.id === loginVault().id)?.state).toBe("needsUnlock");
    expect(res.view.notices).toContain(CREATOR_PIN_REREGISTER);
    expect(res.view.creatorIssue).toMatchObject({ kind: "checkpointReregister" });
    expect(res.view.creatorIssue?.vaultIds).toContain(loginVault().id);
    expect(c.holdsVaultKey(secretVault().id)).toBe(true);
  });

  it("形 2 の照合に外れた Vault しか無くても、何をすればよいかの案内を返す", async () => {
    server.accountApi = true;
    const agent = agentForV2([loginVault().id]);
    const c = new Controller(platform);
    await agentLogin(c);
    makePublicWrap(server, EMAIL, loginVault().id);
    agent.tamper = "recipientKeyId";
    const res = await call(c, { type: "unlockAgent" });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error).toBe(NO_VAULT);
    expect(res.view.notices).toContain(VAULT_KEY_REWRAP);
    expect(res.view.creatorIssue).toMatchObject({ kind: "vaultKeyRewrap", vaultIds: [loginVault().id] });
    expect(c.holdsVaultKey(loginVault().id)).toBe(false);
  });

  it("形 2 で受け取った Vault は、同期で行の値や種別が変わったら鍵と平文を捨てる（9-5 #19）", async () => {
    server.accountApi = true;
    agentForV2([loginVault().id, secretVault().id]);
    const c = new Controller(platform);
    await agentLogin(c);
    makePublicWrap(server, EMAIL, loginVault().id);
    expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
    expect(c.holdsVaultKey(loginVault().id)).toBe(true);
    expect(c.view().items.map((i) => i.title)).toContain("Example");

    // 鍵の世代は同じまま、ラップ（署名）だけが変わった。
    const vault = server.vaults.get(loginVault().id)!;
    const parts = vault.wrapped_key.split(":");
    parts[4] = "A".repeat(parts[4]!.length);
    vault.wrapped_key = parts.join(":");
    vault.version = ++server.seq;
    vault.sync_cursor = vault.version;
    const changed = await call(c, { type: "sync" });
    expect(changed.view.vaults.find((v) => v.id === loginVault().id)?.state).toBe("needsUnlock");
    expect(c.holdsVaultKey(loginVault().id)).toBe(false);
    expect(changed.view.items.filter((i) => i.vaultId === loginVault().id)).toEqual([]);
    // ほかの Vault の鍵は残す。
    expect(c.holdsVaultKey(secretVault().id)).toBe(true);

    // 開き直してから、行が対称のラップに変わった。
    expect((await call(c, { type: "unlockAgent" })).ok).toBe(true);
    expect(c.holdsVaultKey(loginVault().id)).toBe(true);
    delete vault.key_wrap_kind;
    delete vault.recipient_key_id;
    delete vault.recipient_key_generation;
    vault.version = ++server.seq;
    vault.sync_cursor = vault.version;
    const flipped = await call(c, { type: "sync" });
    expect(flipped.view.vaults.find((v) => v.id === loginVault().id)?.state).toBe("needsUnlock");
    expect(c.holdsVaultKey(loginVault().id)).toBe(false);
    expect(flipped.view.items.filter((i) => i.vaultId === loginVault().id)).toEqual([]);
  });

  it("つなぐ形でも、同期のたびに署名鍵の一覧の版とダイジェストを照合し、変わったら形 2 の Vault の鍵と平文を捨てる（F2・9-5 #19）", async () => {
    server.accountApi = true;
    agentForV2([loginVault().id, secretVault().id]);
    const c = new Controller(platform);
    await agentLogin(c);
    makePublicWrap(server, EMAIL, loginVault().id);
    expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
    expect(c.holdsVaultKey(loginVault().id)).toBe(true);
    expect(c.holdsVaultKey(secretVault().id)).toBe(true);
    expect(c.view().items.map((i) => i.title)).toContain("Example");

    // 署名の鍵の一覧の版とダイジェストが変わった。
    const pin = server.creatorCheckpoints.get(EMAIL)!;
    server.creatorCheckpoints.set(EMAIL, { ...pin, version: pin.version + 1, digest: toBase64Url(randomBytes(32)) });
    const changed = await call(c, { type: "sync" });
    expect(changed.view.vaults.find((v) => v.id === loginVault().id)?.state).toBe("needsUnlock");
    expect(c.holdsVaultKey(loginVault().id)).toBe(false);
    expect(changed.view.items.filter((i) => i.vaultId === loginVault().id)).toEqual([]);
    expect(changed.view.notices).toContain(CREATOR_PIN_REREGISTER);
    expect(changed.view.creatorIssue).toMatchObject({ kind: "checkpointReregister", vaultIds: [loginVault().id] });
    // 形 2 でない Vault の鍵は残す。
    expect(changed.view.vaults.find((v) => v.id === secretVault().id)?.state).toBe("ok");
    expect(c.holdsVaultKey(secretVault().id)).toBe(true);

    // 版 3 で開き直したあと、サーバの一覧が古い版に戻った（#361）。
    server.creatorCheckpoints.set(EMAIL, { ...pin, version: 3 });
    expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
    server.creatorCheckpoints.set(EMAIL, { ...pin, version: 2, digest: toBase64Url(randomBytes(32)) });
    const older = await call(c, { type: "sync" });
    expect(c.holdsVaultKey(loginVault().id)).toBe(false);
    expect(older.view.notices).toContain(CREATOR_REGISTRY_OLDER);
    expect(older.view.notices).not.toContain(CREATOR_PIN_REREGISTER);
    expect(older.view.creatorIssue).toMatchObject({ kind: "registryOlder", vaultIds: [loginVault().id] });

    // 確認値を戻して開き直したあと、確認値が取れなくなった（同期で行を消した）。
    server.creatorCheckpoints.set(EMAIL, pin);
    expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
    expect(c.holdsVaultKey(loginVault().id)).toBe(true);
    server.creatorCheckpoints.delete(EMAIL);
    const missing = await call(c, { type: "sync" });
    expect(missing.view.vaults.find((v) => v.id === loginVault().id)?.state).toBe("needsUnlock");
    expect(c.holdsVaultKey(loginVault().id)).toBe(false);
    expect(missing.view.notices).toContain(CREATOR_PIN_REREGISTER);
    expect(missing.view.creatorIssue).toMatchObject({ kind: "checkpointReregister", vaultIds: [loginVault().id] });
    expect(c.holdsVaultKey(secretVault().id)).toBe(true);
  });

  it("checkpointBegin から checkpointCompleted で案内を消し、再解錠へ導く（自動では解錠しない）", async () => {
    server.accountApi = true;
    const agent = agentForV2([loginVault().id]);
    const page = `${BASE}/setup/creator-checkpoint#request=AAAAAAAAAAAAAAAAAAAAAA`;
    const sent: unknown[] = [];
    const orig = platform.connectNative!;
    platform.connectNative = () => {
      const port = orig();
      const extra: ((m: unknown) => void)[] = [];
      return {
        postMessage: (m) => {
          sent.push(m);
          const msg = m as { type?: string; id?: number };
          if (msg.type === "checkpoint_begin") {
            queueMicrotask(() => extra.forEach((f) => f({ type: "result", id: msg.id, ok: true, result: { page } })));
          } else port.postMessage(m);
        },
        onMessage: (f) => { extra.push(f); port.onMessage(f); },
        onDisconnect: (f) => port.onDisconnect(f),
        disconnect: () => port.disconnect(),
      };
    };
    const c = new Controller(platform);
    await agentLogin(c);
    makePublicWrap(server, EMAIL, loginVault().id);
    expect((await call(c, { type: "unlockAgent" })).ok).toBe(true);
    const pin = server.creatorCheckpoints.get(EMAIL)!;
    server.creatorCheckpoints.set(EMAIL, { ...pin, version: pin.version + 1, digest: toBase64Url(randomBytes(32)) });
    const stopped = await call(c, { type: "sync" });
    expect(stopped.view.creatorIssue).toMatchObject({ kind: "checkpointReregister", vaultIds: [loginVault().id] });

    expect((await call(c, { type: "checkpointBegin" })).ok).toBe(true);
    expect(sent).toContainEqual(expect.objectContaining({
      type: "checkpoint_begin", checkpoint_origin: BASE,
      checkpoint_account_id: server.user(EMAIL).accountId,
      account_key_id: pin.account_key_id,
    }));
    const unlocksBefore = agent.received.filter((m) => m.type === "unlock").length;
    await c.checkpointCompleted(true, 0);
    expect(c.view()).toMatchObject({ status: "locked", agent: "connected", notices: [], creatorIssue: null });
    expect(agent.received.filter((m) => m.type === "unlock")).toHaveLength(unlocksBefore);

    const reopened = await call(c, { type: "unlockAgent" });
    expect(reopened.ok).toBe(true);
    expect(reopened.view.vaults.find((v) => v.id === loginVault().id)?.state).toBe("ok");
    expect(reopened.view.creatorIssue).toBeNull();
  });

  it("CREATOR_REGISTRY_OLDER では再登録を案内しない", async () => {
    server.accountApi = true;
    agentForV2([loginVault().id]);
    const c = new Controller(platform);
    await agentLogin(c);
    makePublicWrap(server, EMAIL, loginVault().id);
    expect((await call(c, { type: "unlockAgent" })).ok).toBe(true);
    const pin = server.creatorCheckpoints.get(EMAIL)!;
    server.creatorCheckpoints.set(EMAIL, { ...pin, version: 3 });
    expect((await call(c, { type: "unlockAgent" })).ok).toBe(true);
    server.creatorCheckpoints.set(EMAIL, { ...pin, version: 2, digest: toBase64Url(randomBytes(32)) });
    const older = await call(c, { type: "sync" });
    expect(older.view.notices).toContain(CREATOR_REGISTRY_OLDER);
    expect(older.view.notices).not.toContain(CREATOR_PIN_REREGISTER);
    expect(older.view.creatorIssue).toMatchObject({ kind: "registryOlder", vaultIds: [loginVault().id] });
  });

  it("32 件超で未消化が残ったら remainingUnverified を保持して再登録を案内する", async () => {
    server.accountApi = true;
    agentForV2([loginVault().id]);
    const c = new Controller(platform);
    await agentLogin(c);
    makePublicWrap(server, EMAIL, loginVault().id);
    expect((await call(c, { type: "unlockAgent" })).ok).toBe(true);
    const pin = server.creatorCheckpoints.get(EMAIL)!;
    server.creatorCheckpoints.set(EMAIL, { ...pin, version: pin.version + 1, digest: toBase64Url(randomBytes(32)) });
    expect((await call(c, { type: "sync" })).view.creatorIssue).toMatchObject({
      kind: "checkpointReregister",
      remainingUnverified: 0,
    });
    await c.checkpointCompleted(true, 1);
    expect(c.view()).toMatchObject({ status: "locked", notices: [], creatorIssue: null });

    const handle = globalThis.fetch;
    vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
      if (!url.endsWith("/account/creator-keys/checkpoint")) return handle(url, init);
      const next = { ...pin, version: pin.version + 2, digest: toBase64Url(randomBytes(32)) };
      return new Response(JSON.stringify(next), { headers: { "content-type": "application/json" } });
    });
    const reopened = await call(c, { type: "unlockAgent" });
    vi.unstubAllGlobals();
    expect(reopened.view.notices).toContain(CREATOR_PIN_REREGISTER);
    expect(reopened.view.creatorIssue).toMatchObject({
      kind: "checkpointReregister",
      vaultIds: [loginVault().id],
      remainingUnverified: 1,
    });
  });

  it("非同期の照合の最中にロックされたら、受け取った鍵束を残さない（F3）", async () => {
    server.accountApi = true;
    const agent = agentForV2([loginVault().id]);
    const c = new Controller(platform);
    await agentLogin(c);
    makePublicWrap(server, EMAIL, loginVault().id);
    // 照合の中の SHA-256 を止めて、await のあいだを作る。
    const real = crypto.subtle.digest.bind(crypto.subtle);
    let started!: () => void;
    const reached = new Promise<void>((r) => (started = r));
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const spy = vi.spyOn(crypto.subtle, "digest").mockImplementation(async (alg, data) => {
      started();
      await gate;
      return real(alg, data);
    });
    try {
      agent.hold();
      const pending = call(c, { type: "unlockAgent" });
      await vi.waitFor(() => expect(agent.received.some((m) => m.type === "unlock")).toBe(true));
      agent.release();
      await reached;
      expect((await call(c, { type: "lock" })).view.status).toBe("locked");
      release();
      const res = await pending;
      expect(res.view.status).toBe("locked");
      expect(c.holdsVaultKey(loginVault().id)).toBe(false);
      expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
    } finally {
      release();
      spy.mockRestore();
    }
  });

  it("非同期の照合の最中に常駐エージェントがロックされたら、受け取った鍵束を残さずロックする（F3）", async () => {
    server.accountApi = true;
    const agent = agentForV2([loginVault().id]);
    const c = new Controller(platform);
    await agentLogin(c);
    makePublicWrap(server, EMAIL, loginVault().id);
    agent.hold();
    const pending = call(c, { type: "unlockAgent" });
    await vi.waitFor(() => expect(agent.received.some((m) => m.type === "unlock")).toBe(true));
    agent.release();
    // 応答を返した直後、拡張が照合を終える前に常駐エージェントがロックされた。
    agent.set({ locked: true, unlockGeneration: null });
    const res = await pending;
    expect(res.ok).toBe(false);
    expect(res.view.status).toBe("locked");
    expect(res.view.notices).toEqual([LOCKED_AGENT]);
    expect(c.holdsVaultKey(loginVault().id)).toBe(false);
    expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
  });

  /** 承認の API（extension-approvals）のふり。`respond` が返した応答を、その要求だけに使う。 */
  function approvalApi(): {
    calls: { path: string; body: Record<string, unknown> }[];
    respond: (fn: (path: string, body: Record<string, unknown>) => globalThis.Response | null) => void;
  } {
    const calls: { path: string; body: Record<string, unknown> }[] = [];
    let respond: (path: string, body: Record<string, unknown>) => globalThis.Response | null = () => null;
    const real = globalThis.fetch;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string, init?: RequestInit) => {
        const path = new URL(input, "http://localhost").pathname.replace(/^\/api\/v1/, "");
        if (!path.startsWith("/auth/extension-approvals/")) return real(input, init);
        const body = typeof init?.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : {};
        calls.push({ path, body });
        const res = respond(path, body);
        if (!res) throw new Error(`unexpected ${path}`);
        return res;
      }),
    );
    return {
      calls,
      respond: (fn) => {
        respond = fn;
      },
    };
  }

  const json = (status: number, value: unknown): globalThis.Response =>
    new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json" } });

  const STARTED = {
    pending_login_id: "pending-1",
    poll_secret: "poll-secret-1",
    user_code: "ABCD-EFGH",
    device_name: "Chrome 拡張機能",
    // サーバが実際に返す形（crates/serk-server/tests/extension_approval.rs と同じ。#415）
    verification_uri: `${BASE}/login/approve?flow=extension`,
    verification_uri_complete: `${BASE}/login/approve?flow=extension#code=ABCD-EFGH`,
    // 控えを読むときに期限切れと見なされないよう、実際の現在時刻から先にする。
    expires_at: Date.now() + 60 * 60 * 1000,
    interval: 5,
  };

  /** 承認で発行したセッションの応答。最初の要求に答えられるよう、フェイクのサーバにもセッションを登録する。 */
  const issued = (vaultIds: string[], name = "issued") => {
    const sessionId = `ext-session-${name}`;
    const access = `access-${name}`;
    const refresh = `refresh-${name}`;
    server.sessions.set(sessionId, { email: EMAIL, scope: vaultIds, revoked: false });
    server.access.add(access);
    server.refresh.set(refresh, true);
    for (const token of [access, refresh]) {
      server["tokenOwner"].set(token, EMAIL);
      server["tokenSession"].set(token, sessionId);
    }
    return {
      session_id: sessionId,
      token_type: "Bearer",
      access_token: access,
      access_expires_at: 2_000_000,
      refresh_token: refresh,
      refresh_expires_at: 3_000_000,
      account_id: server.user(EMAIL).accountId,
      email: EMAIL,
      vault_ids: vaultIds,
      missing_vault_ids: [],
      recovery_used_at: null,
      recovery_used_device: null,
    };
  };

  it("パスキーの承認でログインを始め、承認されたら kdf を持たないアカウントを保存する（ADR 0014 の 9-4）", async () => {
    const agent = agentFor([loginVault().id, secretVault().id]);
    const approval = approvalApi();
    let polls = 0;
    approval.respond((path) => {
      if (path === "/auth/extension-approvals/start") return json(200, STARTED);
      if (path === "/auth/extension-approvals/poll") {
        polls += 1;
        return polls === 1 ? json(202, { status: "pending" }) : json(200, issued([loginVault().id, secretVault().id]));
      }
      return null;
    });
    const c = new Controller(platform);
    const started = await c.startAgentPasskeyLogin(BASE, EMAIL, "test-extension");
    expect(started.user_code).toBe("ABCD-EFGH");
    expect(agent.connected).toBe(true);
    expect(approval.calls[0]).toEqual({
      path: "/auth/extension-approvals/start",
      body: {
        email: EMAIL,
        device_name: "Chrome 拡張機能",
        extension_id: "test-extension",
        vault_ids: [loginVault().id, secretVault().id],
      },
    });
    expect(await c.pollAgentPasskeyLogin("pending-1", "poll-secret-1")).toBe("pending");
    expect(await c.pollAgentPasskeyLogin("pending-1", "poll-secret-1")).toBe("issued");
    const { account } = stored();
    expect(account.kdf).toBeNull();
    expect(account.secretKey).toBeNull();
    expect(account.agent).toBe(true);
    expect(account.agentScope).toEqual([loginVault().id, secretVault().id]);
    expect(account.vaultIds).toEqual([loginVault().id, secretVault().id]);
    expect(account.accountId).toBe(server.user(EMAIL).accountId);
    expect(account.email).toBe(EMAIL);
    expect(account.masterKdf).toBeNull();
    expect(account.refreshToken).toBe("refresh-issued");
    // ログインのあとはロックの状態で、解錠には Windows Hello の承認が別に要る
    expect(c.view().status).toBe("locked");
    expect(c.holdsVaultKey(loginVault().id)).toBe(false);
    expect(platform.session.read(SESSION_AGENT_APPROVAL)).toBeUndefined();
    const unlock = await call(c, { type: "unlock", password: PASSWORD, secretKey: seeded.secretKey });
    expect(unlock.ok).toBe(false);
    if (!unlock.ok) expect(unlock.error).toBe(AGENT_HELLO_ONLY);
  });

  it("承認でのログインでは、アカウントが決まってから、ほかのアカウントへの許可を範囲から除く（#368）", async () => {
    const agent = agentFor([loginVault().id]);
    agent.others = [
      { vaultId: "same-server", origin: BASE, accountId: "acct-other" },
      { vaultId: "other-server", origin: "https://other.example.com", accountId: agentPeer().accountId },
    ];
    const approval = approvalApi();
    approval.respond((path) => {
      if (path === "/auth/extension-approvals/start") return json(200, STARTED);
      if (path === "/auth/extension-approvals/poll") return json(200, { ...issued([loginVault().id]), missing_vault_ids: ["same-server"] });
      return null;
    });
    const c = new Controller(platform);
    await c.startAgentPasskeyLogin(BASE, EMAIL, "test-extension");
    expect(approval.calls[0]!.body).toMatchObject({ vault_ids: [loginVault().id, "same-server"] });
    expect(await c.pollAgentPasskeyLogin("pending-1", "poll-secret-1")).toBe("issued");
    expect(stored().account).toMatchObject({ vaultIds: [loginVault().id], agentScope: [loginVault().id], scopeMissing: { ids: [] } });
    expect((await call(c, { type: "getState" })).view.scopeChange).toBeUndefined();
  });

  it("承認でのログインでも、同じアカウントの第 2 段の控えは残す", async () => {
    const masterKdf = { memory_kib: 65536, iterations: 3, parallelism: 1, salt: "AAAAAAAAAAAAAAAAAAAAAA" };
    await platform.local.set({
      [LOCAL_ACCOUNT]: {
        serverUrl: BASE,
        email: EMAIL,
        kdf: { memory_kib: 64, iterations: 1, parallelism: 1, salt: "AAAAAAAAAAAAAAAAAAAAAA" },
        masterKdf,
        secretKey: null,
        refreshToken: null,
        sessionId: null,
        vaultIds: [loginVault().id],
        accountId: server.user(EMAIL).accountId,
      },
    });
    agentFor([loginVault().id]);
    const approval = approvalApi();
    approval.respond((path) => {
      if (path === "/auth/extension-approvals/start") return json(200, STARTED);
      if (path === "/auth/extension-approvals/poll") return json(200, issued([loginVault().id]));
      return null;
    });
    const c = new Controller(platform);
    await c.start();
    await c.startAgentPasskeyLogin(BASE, EMAIL, "test-extension");
    expect(await c.pollAgentPasskeyLogin("pending-1", "poll-secret-1")).toBe("issued");
    expect(stored().account.masterKdf).toEqual(masterKdf);
    expect(stored().account.kdf).toBeNull();
  });

  it("取り消すとサーバの要求を消し、service worker が起き直しても待ちを続けられる", async () => {
    agentFor([loginVault().id]);
    const approval = approvalApi();
    approval.respond((path) => {
      if (path === "/auth/extension-approvals/start") return json(200, STARTED);
      if (path === "/auth/extension-approvals/cancel") return new Response(null, { status: 204 });
      return null;
    });
    const c = new Controller(platform);
    await c.startAgentPasskeyLogin(BASE, EMAIL, "test-extension");
    // service worker が止まり、起き直した（session の控えから続ける）
    const c2 = new Controller(platform);
    await c2.cancelAgentPasskeyLogin("pending-1", "poll-secret-1");
    expect(approval.calls.at(-1)).toEqual({
      path: "/auth/extension-approvals/cancel",
      body: { pending_login_id: "pending-1", poll_secret: "poll-secret-1" },
    });
    await expect(c2.pollAgentPasskeyLogin("pending-1", "poll-secret-1")).rejects.toThrow(AGENT_APPROVAL_NOT_STARTED);
  });

  it("承認の待ちが 410（期限切れ・拒否・取り消し）になったら、待ちの控えを消す", async () => {
    agentFor([loginVault().id]);
    const approval = approvalApi();
    approval.respond((path) => {
      if (path === "/auth/extension-approvals/start") return json(200, STARTED);
      if (path === "/auth/extension-approvals/poll") return json(410, { error: "login_expired" });
      return null;
    });
    const c = new Controller(platform);
    await c.startAgentPasskeyLogin(BASE, EMAIL, "test-extension");
    expect(platform.session.read(SESSION_AGENT_APPROVAL)).toBeDefined();
    await expect(c.pollAgentPasskeyLogin("pending-1", "poll-secret-1")).rejects.toThrow();
    expect(platform.session.read(SESSION_AGENT_APPROVAL)).toBeUndefined();
  });

  it("パスキーでのログインも、ポップアップを開き直さずに受け取り、期限が切れたら知らせる", async () => {
    agentFor([loginVault().id]);
    const approval = approvalApi();
    let answer = () => json(410, { error: "login_expired" });
    approval.respond((path) => (path === "/auth/extension-approvals/start" ? json(200, STARTED) : answer()));
    const c = new Controller(platform);
    await c.startAgentPasskeyLogin(BASE, EMAIL, "test-extension");
    await c.onAlarm();
    expect(c.view()).toMatchObject({ status: "signedOut", notices: [APPROVAL_EXPIRED] });
    expect(c.view().agentPasskeyPending).toBeUndefined();
    answer = () => json(200, issued([loginVault().id]));
    await c.startAgentPasskeyLogin(BASE, EMAIL, "test-extension");
    await c.onAlarm();
    expect(c.view()).toMatchObject({ status: "locked", notices: [] });
  });

  it("承認の画面でない verification_uri は空にして、ポップアップと控えに渡さない", async () => {
    agentFor([loginVault().id]);
    const approval = approvalApi();
    for (const uri of ["javascript:alert(1)", "https://evil.example.com/login/approve"]) {
      approval.respond((path) => (path === "/auth/extension-approvals/start" ? json(200, { ...STARTED, verification_uri: uri }) : null));
      const c = new Controller(platform);
      const started = await c.startAgentPasskeyLogin(BASE, EMAIL, "test-extension");
      expect(started.verification_uri).toBe("");
      expect(c.view().agentPasskeyPending?.verificationUri).toBe("");
      expect(platform.session.read(SESSION_AGENT_APPROVAL)).toMatchObject({ verificationUri: "" });
    }
  });

  it("サーバの間隔は 1〜25 秒に丸め、控えにも丸めた値を置く", async () => {
    agentFor([loginVault().id]);
    const approval = approvalApi();
    const c = new Controller(platform);
    approval.respond((path) => (path === "/auth/extension-approvals/start" ? json(200, { ...STARTED, interval: 0 }) : null));
    expect((await c.startAgentPasskeyLogin(BASE, EMAIL, "test-extension")).interval).toBe(1);
    approval.respond((path) => (path === "/auth/extension-approvals/start" ? json(200, { ...STARTED, interval: 1000 }) : null));
    expect((await c.startAgentPasskeyLogin(BASE, EMAIL, "test-extension")).interval).toBe(25);
    expect(platform.session.read(SESSION_AGENT_APPROVAL)).toMatchObject({ interval: 25 });
  });

  it("ポップアップを閉じて開き直しても、承認の待ちを控えから戻して続けられる", async () => {
    agentFor([loginVault().id]);
    const approval = approvalApi();
    approval.respond((path) => (path === "/auth/extension-approvals/start" ? json(200, STARTED) : null));
    const c = new Controller(platform);
    await c.startAgentPasskeyLogin(BASE, EMAIL, "test-extension");
    // service worker が止まり、ポップアップを開き直して起き直した
    const c2 = new Controller(platform);
    await c2.start();
    expect(c2.view().agentPasskeyPending).toEqual({
      pendingLoginId: "pending-1",
      pollSecret: "poll-secret-1",
      userCode: "ABCD-EFGH",
      verificationUri: `${BASE}/login/approve?flow=extension`,
      expiresAt: STARTED.expires_at,
      interval: 5,
    });
    // 取り消したら、控えも表示も消す
    approval.respond((path) => (path === "/auth/extension-approvals/cancel" ? new Response(null, { status: 204 }) : null));
    await c2.cancelAgentPasskeyLogin("pending-1", "poll-secret-1");
    expect(c2.view().agentPasskeyPending).toBeUndefined();
    expect(platform.session.read(SESSION_AGENT_APPROVAL)).toBeUndefined();
  });

  it("期限の切れた承認の待ちは、起き直しても使わずに捨てる", async () => {
    await platform.session.set({
      [SESSION_AGENT_APPROVAL]: {
        serverUrl: BASE,
        email: EMAIL,
        scope: [],
        pendingId: "pending-1",
        pollSecret: "poll-secret-1",
        userCode: "ABCD-EFGH",
        verificationUri: "",
        expiresAt: Date.now() - 1,
        interval: 5,
      },
    });
    const c = new Controller(platform);
    await c.start();
    expect(c.view().agentPasskeyPending).toBeUndefined();
    expect(platform.session.read(SESSION_AGENT_APPROVAL)).toBeUndefined();
  });

  it("承認で発行したセッションの確認は、master-kdf ではなく範囲の外でも通る確認値で行う（ADR 0014 の 9-4）", async () => {
    agentFor([loginVault().id]);
    const approval = approvalApi();
    approval.respond((path) => {
      if (path === "/auth/extension-approvals/start") return json(200, STARTED);
      if (path === "/auth/extension-approvals/poll") return json(200, issued([loginVault().id]));
      return null;
    });
    const c = new Controller(platform);
    await c.startAgentPasskeyLogin(BASE, EMAIL, "test-extension");
    expect(await c.pollAgentPasskeyLogin("pending-1", "poll-secret-1")).toBe("issued");
    server.requests.length = 0;
    expect((await call(c, { type: "getState" })).ok).toBe(true);
    const paths = server.requests.map((r) => r.path);
    expect(paths).toContain("/api/v1/account/creator-keys/checkpoint");
    expect(paths).not.toContain("/api/v1/account/master-kdf");
  });

  it("handle 経由で、承認ログインの開始・問い合わせ（pending → issued）・取り消し・期限切れが通る", async () => {
    agentFor([loginVault().id]);
    const approval = approvalApi();
    let polls = 0;
    approval.respond((path) => {
      if (path === "/auth/extension-approvals/start") return json(200, STARTED);
      if (path === "/auth/extension-approvals/poll") {
        polls += 1;
        return polls === 1 ? json(202, { status: "pending" }) : json(200, issued([loginVault().id]));
      }
      if (path === "/auth/extension-approvals/cancel") return new Response(null, { status: 204 });
      return null;
    });
    const c = new Controller(platform);
    const started = await call(c, { type: "agentPasskeyStart", serverUrl: BASE, email: EMAIL, extensionId: "test-extension" });
    expect(started.ok).toBe(true);
    if (!started.ok) return;
    expect(started.agentPasskeyStarted).toEqual({
      pendingLoginId: "pending-1",
      pollSecret: "poll-secret-1",
      userCode: "ABCD-EFGH",
      verificationUri: `${BASE}/login/approve?flow=extension`,
      verificationUriComplete: `${BASE}/login/approve?flow=extension#code=ABCD-EFGH`,
      expiresAt: STARTED.expires_at,
      interval: 5,
    });

    const pending = await call(c, { type: "agentPasskeyPoll", pendingId: "pending-1", pollSecret: "poll-secret-1" });
    expect(pending.ok).toBe(true);
    if (pending.ok) expect(pending.agentPasskeyPollStatus).toBe("pending");
    const issuedRes = await call(c, { type: "agentPasskeyPoll", pendingId: "pending-1", pollSecret: "poll-secret-1" });
    expect(issuedRes.ok).toBe(true);
    if (issuedRes.ok) expect(issuedRes.agentPasskeyPollStatus).toBe("issued");

    // もう一度始めてから取り消す（サーバの要求を消し、待ちの控えも消す）。
    expect((await call(c, { type: "agentPasskeyStart", serverUrl: BASE, email: EMAIL, extensionId: "test-extension" })).ok).toBe(true);
    const cancelled = await call(c, { type: "agentPasskeyCancel", pendingId: "pending-1", pollSecret: "poll-secret-1" });
    expect(cancelled.ok).toBe(true);
    expect(approval.calls.at(-1)).toEqual({
      path: "/auth/extension-approvals/cancel",
      body: { pending_login_id: "pending-1", poll_secret: "poll-secret-1" },
    });

    // 410（期限切れ・拒否・取り消し）は、エラーではなく expired で返す。
    approval.respond((path) => {
      if (path === "/auth/extension-approvals/start") return json(200, STARTED);
      if (path === "/auth/extension-approvals/poll") return json(410, { error: "login_expired" });
      return null;
    });
    expect((await call(c, { type: "agentPasskeyStart", serverUrl: BASE, email: EMAIL, extensionId: "test-extension" })).ok).toBe(true);
    const expired = await call(c, { type: "agentPasskeyPoll", pendingId: "pending-1", pollSecret: "poll-secret-1" });
    expect(expired.ok).toBe(true);
    if (expired.ok) expect(expired.agentPasskeyPollStatus).toBe("expired");
  });

  describe("承認で発行したセッションの最初の要求と、前のセッションの控え（ADR 0014 の 9-4）", () => {
    beforeEach(() => {
      // 承認の API を持つサーバは `GET /account` も持つ
      server.accountApi = true;
    });

    const isCheckpoint = (_: string, path: string) => path.endsWith("/account/creator-keys/checkpoint");
    const isRefresh = (_: string, path: string) => path.endsWith("/auth/refresh");
    const revoked = (id: string) => server.sessions.get(id)!.revoked;

    /** 承認でログインする。`result` は問い合わせの応答（発行されたセッション）。 */
    async function approve(c: Controller, result: () => Record<string, unknown>, email = EMAIL): Promise<Response> {
      const approval = approvalApi();
      approval.respond((path) => {
        if (path === "/auth/extension-approvals/start") return json(200, STARTED);
        if (path === "/auth/extension-approvals/poll") return json(200, result());
        return null;
      });
      const started = await call(c, { type: "agentPasskeyStart", serverUrl: BASE, email, extensionId: "test-extension" });
      expect(started.ok).toBe(true);
      return call(c, { type: "agentPasskeyPoll", pendingId: "pending-1", pollSecret: "poll-secret-1" });
    }

    /** マスターパスワードでログインしたつなぐ形から始める。返すのは前のアカウントの記録。 */
    async function signedInAgent(): Promise<{ c: Controller; before: ReturnType<typeof stored>["account"] }> {
      agentFor([loginVault().id]);
      const c = new Controller(platform);
      await agentLogin(c);
      await flush();
      return { c, before: stored().account };
    }

    it("最初の要求が成功してから、旧セッションを失効させる", async () => {
      const { c, before } = await signedInAgent();
      server.requests.length = 0;
      const release = server.hold(isCheckpoint);
      const polling = approve(c, () => issued([loginVault().id]));
      await vi.waitFor(() => expect(server.requests.some((r) => isCheckpoint(r.method, r.path))).toBe(true));
      await flush();
      // 応答が届くまでは、新しいセッションを保存し、旧セッションを控えに残す
      expect(stored().account.sessionId).toBe("ext-session-issued");
      expect(stored().account.unconfirmed?.previous).toEqual(before);
      expect(revoked(before.sessionId!)).toBe(false);
      expect(platform.local.read(LOCAL_REVOCATIONS)).toBeUndefined();
      release();
      const res = await polling;
      expect(res.ok && res.agentPasskeyPollStatus).toBe("issued");
      await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
      expect(stored().account.unconfirmed).toBeUndefined();
      expect(stored().account.refreshToken).toBe("refresh-issued");
      expect(revoked("ext-session-issued")).toBe(false);
    });

    /** 範囲の変更のテストの共通部分。`agent` のポリシーを変えてから使う。 */
    type Change = { c: Controller; agent: FakeAgent; before: ReturnType<typeof stored>["account"]; api: ReturnType<typeof approvalApi> };
    const scopeCalls = (api: Change["api"]) => api.calls.filter((r) => r.path === "/auth/extension-approvals/scope-change");

    /**
     * サーバの範囲の変更のふり。アカウントにある Vault で範囲を組み、今の範囲と同じなら `unchanged` を返す。
     * `poll` は問い合わせの応答（無ければ承認待ち）。
     */
    function scopeChangeApi(poll: (vaultIds: string[]) => globalThis.Response | null = () => null) {
      const api = approvalApi();
      let scope: string[] = [];
      api.respond((path, body) => {
        if (path === "/auth/extension-approvals/scope-change") {
          const asked = body.vault_ids as string[];
          scope = asked.filter((id) => server.vaults.has(id));
          const missing_vault_ids = asked.filter((id) => !server.vaults.has(id));
          if (scope.length === 0) return json(400, { error: "empty_scope" });
          const current = server.sessions.get(stored().account.sessionId!)!.scope!;
          const unchanged = [...current].sort().join() === [...scope].sort().join();
          return json(200, unchanged
            ? { status: "unchanged", vault_ids: scope, missing_vault_ids }
            : { ...STARTED, status: "pending", vault_ids: scope, missing_vault_ids });
        }
        if (path === "/auth/extension-approvals/poll") return poll(scope) ?? json(202, { status: "pending" });
        if (path === "/auth/extension-approvals/cancel") return new Response(null, { status: 204 });
        return null;
      });
      return api;
    }

    /** `from` を範囲にしてログインしたあと、ポリシーを `to` に変える。 */
    async function changed(from: string[], to: string[], poll?: (vaultIds: string[]) => globalThis.Response | null): Promise<Change> {
      const agent = agentFor(from);
      const c = new Controller(platform);
      await agentLogin(c);
      await flush();
      const before = stored().account;
      const api = scopeChangeApi(poll);
      agent.set({ extensionVaults: to, policyVersion: 2 });
      await flush();
      return { c, agent, before, api };
    }

    describe("範囲の変更の開始", () => {
      it("解錠しようとしたら、セッションを失効させずに今のセッションで変更を始め、確認コードを出す", async () => {
        const both = [loginVault().id, secretVault().id];
        const { c, agent, before, api } = await changed([loginVault().id], both);
        const res = await call(c, { type: "unlockAgent" });
        expect(res.ok).toBe(true);
        expect(res.view.status).toBe("locked");
        expect(res.view.agentPasskeyPending).toMatchObject({ userCode: "ABCD-EFGH", scopeChange: true });
        expect(scopeCalls(api)).toEqual([
          { path: "/auth/extension-approvals/scope-change", body: { extension_id: "test-extension", vault_ids: both } },
        ]);
        expect(agent.received.some((m) => m.type === "unlock")).toBe(false);
        // 前のセッションと範囲は、承認が済むまで変えない
        const { account } = stored();
        expect(account.sessionId).toBe(before.sessionId);
        expect(account.vaultIds).toEqual(before.vaultIds);
        expect(account.scopeChange).toEqual({ policyVersion: 2, expiresAt: STARTED.expires_at, dropped: false });
        expect(revoked(before.sessionId!)).toBe(false);
        // ポーリングの秘密は session にだけ置く
        expect(platform.session.read(SESSION_AGENT_APPROVAL)).toMatchObject({ kind: "scopeChange", pollSecret: "poll-secret-1" });
        expect(JSON.stringify([...platform.local.values])).not.toContain("poll-secret-1");
      });

      it("解錠中にポリシーから Vault が外れたら、承認を待たずに鍵と平文を捨てる", async () => {
        const agent = agentFor([loginVault().id, secretVault().id]);
        const c = new Controller(platform);
        await agentLogin(c);
        expect((await call(c, { type: "unlockAgent" })).view.items).toHaveLength(2);
        const api = scopeChangeApi();
        agent.set({ extensionVaults: [loginVault().id], policyVersion: 2 });
        await flush();
        expect(c.view().status).toBe("locked");
        expect(c.view().notices).toEqual([AGENT_POLICY_CHANGED]);
        expect(c.view().items).toEqual([]);
        expect(c.holdsVaultKey(secretVault().id)).toBe(false);
        // まだ何も選んでいないので、要求は作らない
        expect(scopeCalls(api)).toHaveLength(0);
        expect(c.view().agentPasskeyPending).toBeUndefined();
        await call(c, { type: "scopeChangeStart" });
        expect(c.view().agentPasskeyPending?.scopeChange).toBe(true);
        expect(stored().account.scopeChange?.dropped).toBe(true);
      });

      it("無い ID が増えただけなら、承認を求めずにそのまま解錠し、同じポリシーの版では聞き直さない（9-5 #30）", async () => {
        const list = [loginVault().id, "vault-of-another-account"];
        const { c, agent, before, api } = await changed([loginVault().id], list);
        expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
        expect(stored().account).toMatchObject({
          sessionId: before.sessionId,
          vaultIds: [loginVault().id],
          agentScope: list,
          scopeMissing: { policyVersion: 2, ids: ["vault-of-another-account"] },
        });
        expect(stored().account.scopeChange).toBeUndefined();
        await call(c, { type: "lock" });
        expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
        expect(scopeCalls(api)).toHaveLength(1);
        // ポリシーの版が変わったら、また数える
        agent.set({ policyVersion: 3 });
        await flush();
        expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
        expect(scopeCalls(api)).toHaveLength(2);
        expect(stored().account.scopeMissing?.policyVersion).toBe(3);
      });

      it("ポリシーの一覧が控えと同じでも、範囲に無い Vault があれば変更を始める（9-5 #30）", async () => {
        const both = [loginVault().id, secretVault().id];
        const { before } = await changed([loginVault().id], [loginVault().id]);
        // 前の版でログインした記録：公開鍵ラップの Vault を範囲から外し、一覧は全件を控えていた
        await platform.local.set({ [LOCAL_ACCOUNT]: { ...before, agentScope: both, scopeMissing: undefined } });
        agentFor(both);
        const c = new Controller(platform);
        await call(c, { type: "unlockAgent" });
        expect(c.view().agentPasskeyPending?.scopeChange).toBe(true);
      });

      it("範囲の Vault が 404 で、ポリシーに残っていれば変更を始める", async () => {
        const agent = agentFor([loginVault().id, secretVault().id]);
        const c = new Controller(platform);
        await agentLogin(c);
        const { sessionId } = stored().account;
        const api = scopeChangeApi();
        server.vaults.delete(secretVault().id);
        await call(c, { type: "unlockAgent" });
        expect(scopeCalls(api)).toHaveLength(1);
        expect(c.view().agentPasskeyPending?.scopeChange).toBe(true);
        expect(agent.received.some((m) => m.type === "unlock")).toBe(false);
        expect(stored().account.scopeMissing).toEqual({ policyVersion: 1, ids: [secretVault().id] });
        expect(revoked(sessionId!)).toBe(false);
      });

      it("拡張に出す Vault が 1 つも残らなければ、前のセッションを失効させる", async () => {
        const { c, before, api } = await changed([loginVault().id], []);
        const res = await call(c, { type: "unlockAgent" });
        expect(res.ok).toBe(false);
        if (!res.ok) expect(res.error).toBe(AGENT_NO_VAULT);
        expect(res.view.status).toBe("needsLogin");
        expect(scopeCalls(api)).toHaveLength(0);
        await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
      });

      it("変更を待っているあいだにログアウトしたら、待ちも消す", async () => {
        const { c, before } = await changed([loginVault().id], [loginVault().id, secretVault().id]);
        await call(c, { type: "scopeChangeStart" });
        const res = await call(c, { type: "logout" });
        expect(res.view.agentPasskeyPending).toBeUndefined();
        expect(platform.session.read(SESSION_AGENT_APPROVAL)).toBeUndefined();
        expect(platform.local.read(LOCAL_ACCOUNT)).toBeUndefined();
        expect(revoked(before.sessionId!)).toBe(true);
      });
    });

    describe("範囲の変更の受け取り", () => {
      const poll = (c: Controller) => call(c, { type: "agentPasskeyPoll", pendingId: "pending-1", pollSecret: "poll-secret-1" });
      const logouts = () =>
        server.requests.filter((r) => r.path.endsWith("/auth/logout") && JSON.stringify(r.headers).includes("access-issued"));

      it("増えるだけ・減るだけ・両方の変更を、マスターパスワードを打たずに反映し、前のセッションを失効させる", async () => {
        const [a, b] = [loginVault().id, secretVault().id];
        for (const [i, [from, to]] of ([[[a], [a, b]], [[a, b], [a]], [[a], [b]]] as [string[], string[]][]).entries()) {
          const { c, before } = await changed(from, to, (ids) => json(200, issued(ids, `change-${i}`)));
          await call(c, { type: "unlockAgent" });
          const res = await poll(c);
          expect(res.ok && res.agentPasskeyPollStatus).toBe("issued");
          expect(res.view.status).toBe("locked");
          expect(res.view.agentPasskeyPending).toBeUndefined();
          const { account } = stored();
          expect(account).toMatchObject({ sessionId: `ext-session-change-${i}`, vaultIds: to, agentScope: to });
          expect(account.unconfirmed).toBeUndefined();
          expect(account.scopeChange).toBeUndefined();
          // セッションと範囲のほかは変えない
          expect(account.kdf).toEqual(before.kdf);
          expect(account.accountId).toBe(before.accountId);
          await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
          const unlocked = await call(c, { type: "unlockAgent" });
          expect(unlocked.view.status).toBe("unlocked");
          expect(unlocked.view.vaults.map((v) => v.id)).toEqual(to);
          await call(c, { type: "logout" });
        }
      });

      it("確認に外れたら、発行されたセッションに /auth/logout を送らず、前のセッションのまま残す", async () => {
        const both = [loginVault().id, secretVault().id];
        for (const bad of [{ vault_ids: [...both, "not-requested"] }, { account_id: "acct-other" }]) {
          const { c, before } = await changed([loginVault().id], both, (ids) => json(200, { ...issued(ids), ...bad }));
          await call(c, { type: "scopeChangeStart" });
          server.requests.length = 0;
          const res = await poll(c);
          expect(res.ok).toBe(false);
          if (!res.ok) expect(res.error).toBe(APPROVAL_LOST);
          await flush();
          await flush();
          expect(res.view.status).toBe("locked");
          expect(res.view.accountChanged).toBeNull();
          expect(stored().account.sessionId).toBe(before.sessionId);
          expect(revoked(before.sessionId!)).toBe(false);
          expect(logouts()).toEqual([]);
          expect(platform.local.read(LOCAL_REVOCATIONS)).toBeUndefined();
          await call(c, { type: "logout" });
        }
      });

      it("ポーリングの応答が失われても、前のセッションでやり直せる（9-5 #32）", async () => {
        const both = [loginVault().id, secretVault().id];
        const answers = [
          () => {
            throw new TypeError("network");
          },
          () => json(409, { error: "already_issued" }),
        ];
        const { c, before } = await changed([loginVault().id], both, (ids) => (answers.shift() ?? (() => json(200, issued(ids))))());
        await call(c, { type: "scopeChangeStart" });
        const lost = await poll(c);
        expect(lost.ok).toBe(false);
        expect(lost.view.agentPasskeyPending).toBeDefined();
        const again = await poll(c);
        expect(again.ok).toBe(false);
        if (!again.ok) expect(again.error).toBe(APPROVAL_LOST);
        expect(again.view.agentPasskeyPending).toBeUndefined();
        expect(again.view.status).toBe("locked");
        expect(revoked(before.sessionId!)).toBe(false);
        await call(c, { type: "scopeChangeStart" });
        expect((await poll(c)).ok).toBe(true);
        expect(stored().account.vaultIds).toEqual(both);
        await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
      });

      it("新しいトークンを保存したあと、最初の要求の前に期限が切れたら、起き直した拡張が前のセッションに戻り、やり直せる（9-5 #36）", async () => {
        const both = [loginVault().id, secretVault().id];
        const { c, before } = await changed([loginVault().id], both, (ids) => json(200, issued(ids)));
        await call(c, { type: "scopeChangeStart" });
        server.failNext(isCheckpoint, "network");
        expect((await poll(c)).ok).toBe(true);
        expect(stored().account.sessionId).toBe("ext-session-issued");
        expect(stored().account.unconfirmed).toMatchObject({ scopeChange: true, previous: { sessionId: before.sessionId } });
        // 期限が切れた（サーバが新しいセッションを捨てた）あと、ブラウザを開き直す
        server.sessions.get("ext-session-issued")!.revoked = true;
        platform.session.closeBrowser();
        server.requests.length = 0;
        const c2 = new Controller(platform);
        await c2.start();
        await vi.waitFor(() => expect(stored().account.sessionId).toBe(before.sessionId));
        expect(stored().account.vaultIds).toEqual(before.vaultIds);
        expect(revoked(before.sessionId!)).toBe(false);
        expect(logouts()).toEqual([]);
        await flush();
        expect((await call(c2, { type: "scopeChangeStart" })).view.agentPasskeyPending?.scopeChange).toBe(true);
      });

      it("最初の要求がリフレッシュでも、前のセッションを失効させて確定する（9-5 #36）", async () => {
        const both = [loginVault().id, secretVault().id];
        const { c, before } = await changed([loginVault().id], both, (ids) => {
          const result = issued(ids);
          server.access.delete(result.access_token);
          return json(200, result);
        });
        await call(c, { type: "scopeChangeStart" });
        expect((await poll(c)).ok).toBe(true);
        expect(stored().account.unconfirmed).toBeUndefined();
        expect(stored().account.sessionId).toBe("ext-session-issued");
        await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
      });

      it("ポップアップを一度も開き直さなくても、承認されたら受け取って反映し、前のセッションを失効させる", async () => {
        const [a, b] = [loginVault().id, secretVault().id];
        for (const [i, [from, to]] of ([[[a], [a, b]], [[a, b], [a]]] as [string[], string[]][]).entries()) {
          for (const restart of [false, true]) {
            const name = `alarm-${i}-${restart}`;
            let approved = false;
            const { c, before } = await changed(from, to, (ids) => (approved ? json(200, issued(ids, name)) : null));
            await call(c, { type: "scopeChangeStart" });
            await c.onAlarm();
            expect(c.view().scopeChange?.state).toBe("pending");
            approved = true;
            // service worker が止まっていても、定期の確認で起きて受け取る。期限の直前の承認も捨てない
            const c2 = restart ? new Controller(platform) : c;
            platform.clock.now = STARTED.expires_at;
            await c2.onAlarm();
            expect(stored().account).toMatchObject({ sessionId: `ext-session-${name}`, vaultIds: to });
            expect(stored().account.unconfirmed).toBeUndefined();
            await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
            await c2.onAlarm();
            expect(c2.view().status).toBe("locked");
            expect(c2.view().scopeChange).toBeUndefined();
            expect(c2.view().notices).toEqual([]);
            platform.clock.now = 1_000_000;
            expect((await call(c2, { type: "unlockAgent" })).view.vaults.map((v) => v.id)).toEqual(to);
            await call(c2, { type: "logout" });
          }
        }
      });

      it("定期の確認で受け取ったあとに届いたポップアップの問い合わせは、受け取り済みと返し、取りやめは何もしない", async () => {
        const both = [loginVault().id, secretVault().id];
        const { c } = await changed([loginVault().id], both, (ids) => json(200, issued(ids)));
        await call(c, { type: "scopeChangeStart" });
        await c.onAlarm();
        const res = await poll(c);
        expect(res.ok && res.agentPasskeyPollStatus).toBe("issued");
        for (const type of ["scopeChangeCancel", "agentPasskeyCancel"] as const) {
          await call(c, type === "scopeChangeCancel" ? { type } : { type, pendingId: "pending-1", pollSecret: "poll-secret-1" });
          expect(c.view().scopeChange).toBeUndefined();
          expect(stored().account.scopeDeclined).toBeUndefined();
        }
        expect(stored().account.vaultIds).toEqual(both);
      });

      it("429 は slow_down だけを待ちにし、試行回数の上限は待ちを残してエラーを出す", async () => {
        const codes = ["slow_down", "too_many_attempts"];
        const { c } = await changed([loginVault().id], [loginVault().id, secretVault().id], () => json(429, { error: codes.shift()! }));
        await call(c, { type: "scopeChangeStart" });
        const slow = await poll(c);
        expect(slow.ok && slow.agentPasskeyPollStatus).toBe("pending");
        const locked = await poll(c);
        expect(locked.ok).toBe(false);
        if (!locked.ok) expect(locked.error).toContain("試行回数が上限に達しました");
        expect(locked.view.scopeChange?.state).toBe("pending");
      });

      it("深くなりすぎた控えから外すとき、確定していない範囲の変更のセッションには失効を送らない", async () => {
        const both = [loginVault().id, secretVault().id];
        const { c, before } = await changed([loginVault().id], both, (ids) => json(200, issued(ids)));
        await call(c, { type: "scopeChangeStart" });
        server.failNext(isCheckpoint, "network");
        await poll(c);
        for (let i = 0; i < MAX_HELD_DEPTH + 1; i += 1) {
          server.failNext(isCheckpoint, "network");
          await approve(c, () => issued(both, `n${i}`));
        }
        await vi.waitFor(() => expect(revoked("ext-session-n0")).toBe(true));
        expect(heldAccounts(stored().account).map((a) => a.sessionId)).not.toContain("ext-session-issued");
        expect(logouts()).toEqual([]);
        expect(revoked("ext-session-issued")).toBe(false);
        expect(revoked(before.sessionId!)).toBe(false);
      });

      it("前の要求の問い合わせでは、今の要求の待ちを終わらせない", async () => {
        const { c } = await changed([loginVault().id], [loginVault().id, secretVault().id], () => json(410, { error: "login_expired" }));
        await call(c, { type: "scopeChangeStart" });
        const res = await call(c, { type: "agentPasskeyPoll", pendingId: "pending-0", pollSecret: "poll-secret-0" });
        expect(res.ok).toBe(false);
        expect(res.view.agentPasskeyPending?.scopeChange).toBe(true);
      });
    });

    describe("範囲の変更の取りやめと期限切れ", () => {
      const poll = (c: Controller) => call(c, { type: "agentPasskeyPoll", pendingId: "pending-1", pollSecret: "poll-secret-1" });
      const expired = () => json(410, { error: "login_expired" });
      const both = () => [loginVault().id, secretVault().id];

      it("外れた Vault が無ければ、取りやめ・期限切れのあとも、前の範囲のまま解錠でき、選べば始め直せる", async () => {
        for (const how of ["cancel", "cancelBeforeStart", "agentPasskeyCancel", "expired"] as const) {
          const { c, agent, before, api } = await changed([loginVault().id], both(), expired);
          expect((await call(c, { type: "getState" })).view.scopeChange).toEqual({ state: "needed", signsOut: false });
          if (how !== "cancelBeforeStart") {
            expect((await call(c, { type: "scopeChangeStart" })).view.scopeChange).toEqual({ state: "pending", signsOut: false });
          }
          if (how === "expired") {
            const res = await poll(c);
            expect(res.ok && res.agentPasskeyPollStatus).toBe("expired");
            expect(res.view.notices).toEqual([SCOPE_CHANGE_EXPIRED]);
          } else if (how === "agentPasskeyCancel") {
            await call(c, { type: "agentPasskeyCancel", pendingId: "pending-1", pollSecret: "poll-secret-1" });
          } else {
            await call(c, { type: "scopeChangeCancel" });
          }
          if (how === "cancel" || how === "agentPasskeyCancel") {
            await vi.waitFor(() => expect(api.calls.at(-1)?.path).toBe("/auth/extension-approvals/cancel"));
          }
          expect(c.view().scopeChange, how).toEqual({ state: "declined", signsOut: false });
          expect(c.view().agentPasskeyPending).toBeUndefined();
          // 起き直しても同じ
          platform.session.closeBrowser();
          const c2 = new Controller(platform);
          const res = await call(c2, { type: "unlockAgent" });
          expect(res.view.status, how).toBe("unlocked");
          expect(res.view.vaults.map((v) => v.id)).toEqual([loginVault().id]);
          expect(revoked(before.sessionId!)).toBe(false);
          await call(c2, { type: "lock" });
          expect((await call(c2, { type: "scopeChangeStart" })).view.scopeChange?.state).toBe("pending");
          await call(c2, { type: "scopeChangeCancel" });
          // ポリシーがまた変わったら、また案内する
          agent.set({ policyVersion: 3 });
          await flush();
          expect(c2.view().scopeChange?.state).toBe("needed");
          await call(c2, { type: "logout" });
        }
      });

      it("外れた Vault があれば、取りやめ・期限切れで前のセッションを失効させる", async () => {
        for (const how of ["cancel", "cancelBeforeStart", "expired"] as const) {
          const { c, before } = await changed(both(), [loginVault().id], expired);
          expect(c.view().scopeChange).toEqual({ state: "needed", signsOut: true });
          if (how !== "cancelBeforeStart") await call(c, { type: "scopeChangeStart" });
          expect(revoked(before.sessionId!)).toBe(false);
          const res = how === "expired" ? await poll(c) : await call(c, { type: "scopeChangeCancel" });
          expect(res.view.status, how).toBe("needsLogin");
          expect(res.view.notices).toEqual([SCOPE_CHANGE_SIGNED_OUT]);
          await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
          expect(platform.session.read(SESSION_AGENT_APPROVAL)).toBeUndefined();
          expect(stored().account.scopeChange).toBeUndefined();
          await call(c, { type: "logout" });
        }
      });

      it("途中でブラウザを閉じたら、期限までは始め直せ、期限が過ぎたら起き直したときに終わらせる", async () => {
        for (const dropped of [false, true]) {
          const [from, to] = dropped ? [both(), [loginVault().id]] : [[loginVault().id], both()];
          const { c, before } = await changed(from, to);
          await call(c, { type: "scopeChangeStart" });
          platform.session.closeBrowser();
          // 期限の前：待ちは戻せないが、前のセッションは残り、始め直せる
          const c2 = new Controller(platform);
          await c2.start();
          await flush();
          expect(c2.view().status).toBe("locked");
          expect(c2.view().scopeChange?.state).toBe("needed");
          expect((await call(c2, { type: "scopeChangeStart" })).view.scopeChange?.state).toBe("pending");
          // 期限のあと：ポップアップを開かなくても終わらせる。常駐エージェントにつながらなくても、控えで決める
          platform.session.closeBrowser();
          platform.clock.now = STARTED.expires_at;
          platform.connectNative = undefined;
          const c3 = new Controller(platform);
          await c3.start();
          await vi.waitFor(() => expect(stored().account.scopeChange).toBeUndefined());
          await flush();
          expect(c3.view().status).toBe(dropped ? "needsLogin" : "locked");
          expect(c3.view().notices).toEqual([dropped ? SCOPE_CHANGE_SIGNED_OUT : SCOPE_CHANGE_EXPIRED]);
          await flush();
          expect(revoked(before.sessionId!)).toBe(dropped);
          platform.clock.now = 1_000_000;
          await call(c3, { type: "logout" });
        }
      });

      it("service worker が動いたままでも、定期の確認で期限切れに気づく", async () => {
        let over = false;
        const { c, before } = await changed(both(), [loginVault().id], () => (over ? expired() : null));
        await call(c, { type: "scopeChangeStart" });
        await c.onAlarm();
        expect(c.view().scopeChange?.state).toBe("pending");
        // 待ちがあるあいだは、端末の時計が進んでいても終わらせず、サーバの 410 で決める
        platform.clock.now = STARTED.expires_at + 1;
        await c.onAlarm();
        expect((await call(c, { type: "getState" })).view.agentPasskeyPending?.scopeChange).toBe(true);
        expect(revoked(before.sessionId!)).toBe(false);
        over = true;
        await c.onAlarm();
        expect(c.view().status).toBe("needsLogin");
        await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
      });

      it("端末の時計が進んでいても、起き直したときに待ちの控えを捨てない", async () => {
        const { c, before } = await changed(both(), [loginVault().id]);
        const api = approvalApi();
        api.respond((path) =>
          path === "/auth/extension-approvals/scope-change"
            ? json(200, { ...STARTED, expires_at: Date.now() - 1, status: "pending", vault_ids: [loginVault().id], missing_vault_ids: [] })
            : json(202, { status: "pending" }));
        await call(c, { type: "scopeChangeStart" });
        platform.clock.now = Date.now();
        const c2 = new Controller(platform);
        await c2.start();
        await flush();
        expect(c2.view().agentPasskeyPending?.scopeChange).toBe(true);
        expect(c2.view().status).toBe("locked");
        expect(revoked(before.sessionId!)).toBe(false);
      });

      it("失効を記録しているあいだにログアウトしたら、消したアカウントを戻さない", async () => {
        const { c, before } = await changed(both(), [loginVault().id], expired);
        await call(c, { type: "scopeChangeStart" });
        let release: () => void = () => undefined;
        const gate = new Promise<void>((r) => (release = r));
        let waiting = false;
        platform.local.beforeSet = async (key) => {
          if (key !== LOCAL_REVOCATIONS) return;
          waiting = true;
          await gate;
        };
        const polling = poll(c);
        await vi.waitFor(() => expect(waiting).toBe(true));
        const logout = call(c, { type: "logout" });
        await flush();
        platform.local.beforeSet = null;
        release();
        await Promise.all([polling, logout]);
        await flush();
        expect(c.view()).toMatchObject({ status: "signedOut", email: null, notices: [] });
        expect(platform.local.read(LOCAL_ACCOUNT)).toBeUndefined();
        await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
      });

      it("404 で気づいた変更を待っているあいだも、解錠や開始で確認コードを替えない", async () => {
        agentFor(both());
        const c = new Controller(platform);
        await agentLogin(c);
        const api = scopeChangeApi();
        server.vaults.delete(secretVault().id);
        await call(c, { type: "unlockAgent" });
        for (const type of ["unlockAgent", "scopeChangeStart"] as const) {
          expect((await call(c, { type })).view.scopeChange?.state).toBe("pending");
        }
        expect(scopeCalls(api)).toHaveLength(1);
        expect(api.calls.some((r) => r.path.endsWith("/cancel"))).toBe(false);
      });

      it("404 で気づいたことを、ログインし直したあとに持ち越さない", async () => {
        agentFor(both());
        const c = new Controller(platform);
        await agentLogin(c);
        const vault = server.vaults.get(secretVault().id)!;
        server.vaults.delete(secretVault().id);
        approvalApi().respond(() => json(500, { error: "internal" }));
        await call(c, { type: "unlockAgent" });
        expect(c.view().scopeChange?.state).toBe("needed");
        await call(c, { type: "logout" });
        server.vaults.set(secretVault().id, vault);
        await agentLogin(c);
        expect(c.view().scopeChange).toBeUndefined();
      });

      it("一覧が空なら、承認を始められないことを表示に入れる", async () => {
        const { c } = await changed([loginVault().id], []);
        expect(c.view().scopeChange).toEqual({ state: "needed", signsOut: true, empty: true });
      });

      it("パスキーの承認に対応しないサーバでは、理由の分かるエラーを出す", async () => {
        for (const res of [() => json(404, { error: "not_found" }), () => json(503, { error: "passkey_not_configured" })]) {
          const { c } = await changed([loginVault().id], both());
          approvalApi().respond(res);
          const started = await call(c, { type: "scopeChangeStart" });
          expect(started.ok).toBe(false);
          if (!started.ok) expect(started.error).toBe(APPROVAL_UNSUPPORTED);
          await call(c, { type: "logout" });
        }
      });

      it("待っているあいだにポリシーが前の範囲に戻ったら、要求を取り消してそのまま解錠する", async () => {
        const { c, agent, before, api } = await changed(both(), [loginVault().id]);
        await call(c, { type: "scopeChangeStart" });
        agent.set({ extensionVaults: both(), policyVersion: 3 });
        await flush();
        expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
        expect(api.calls.at(-1)?.path).toBe("/auth/extension-approvals/cancel");
        expect(stored().account.scopeChange).toBeUndefined();
        expect(revoked(before.sessionId!)).toBe(false);
      });

      it("待っているあいだに解錠を押しても、確認コードを替えない", async () => {
        const { c, api } = await changed([loginVault().id], both());
        await call(c, { type: "scopeChangeStart" });
        expect((await call(c, { type: "unlockAgent" })).view.scopeChange?.state).toBe("pending");
        expect(scopeCalls(api)).toHaveLength(1);
      });

      it("404 で気づいた変更を始められなくても、取りやめれば残りの Vault を解錠できる", async () => {
        agentFor(both());
        const c = new Controller(platform);
        await agentLogin(c);
        server.vaults.delete(secretVault().id);
        const api = approvalApi();
        api.respond(() => json(404, { error: "not_found" }));
        expect((await call(c, { type: "unlockAgent" })).ok).toBe(false);
        expect(c.view().scopeChange).toEqual({ state: "needed", signsOut: false });
        await call(c, { type: "scopeChangeCancel" });
        const res = await call(c, { type: "unlockAgent" });
        expect(res.view.status).toBe("unlocked");
        expect(res.view.vaults.map((v) => v.state)).toEqual(expect.arrayContaining(["ok", "missing"]));
      });
    });

    describe("範囲を縮める（承認なし）", () => {
      const poll = (c: Controller) => call(c, { type: "agentPasskeyPoll", pendingId: "pending-1", pollSecret: "poll-secret-1" });
      const expired = () => json(410, { error: "login_expired" });
      const both = () => [loginVault().id, secretVault().id];
      const NEW = "vault-new";
      type Fault = "network" | "after" | (() => globalThis.Response);

      /** 縮める API のふり。`calls` は認証を通った要求。`faults` を先に使う（`network` は届かない、`after` はサーバで処理したあとに応答が失われる）。 */
      function shrinkApi() {
        const state = { calls: [] as string[][], faults: [] as Fault[], gate: null as Promise<void> | null, requestCleared: false };
        const real = globalThis.fetch;
        vi.stubGlobal(
          "fetch",
          vi.fn(async (input: string, init: RequestInit = {}) => {
            if (!input.endsWith("/api/v1/auth/extension-session/shrink")) return real(input, init);
            const keep = (JSON.parse(String(init.body)) as { keep_vault_ids: string[] }).keep_vault_ids;
            const token = (init.headers as Record<string, string>).Authorization?.replace("Bearer ", "") ?? "";
            const session = server.access.has(token) ? server.sessions.get(server["tokenSession"].get(token)!) : undefined;
            if (!session || session.revoked) return json(401, { error: "unauthorized" });
            state.calls.push(keep);
            if (state.gate) await state.gate;
            const fault = state.faults.shift();
            if (fault === "network") throw new TypeError("Failed to fetch");
            if (typeof fault === "function") return fault();
            const kept = session.scope!.filter((id) => keep.includes(id));
            if (kept.length === 0) return json(400, { error: "empty_scope" });
            if (kept.length < session.scope!.length) state.requestCleared = true;
            session.scope = kept;
            if (fault === "after") throw new TypeError("Failed to fetch");
            return json(200, { vault_ids: kept });
          }),
        );
        return state;
      }

      /** `from` を範囲にしてログインし、縮める API と範囲の変更の API を用意する（ポリシーはまだ変えない）。 */
      async function ready(from: string[], answer?: (vaultIds: string[]) => globalThis.Response | null) {
        const agent = agentFor(from);
        const c = new Controller(platform);
        await agentLogin(c);
        await flush();
        const before = stored().account;
        const api = scopeChangeApi(answer);
        const shrink = shrinkApi();
        server.vaults.set(NEW, { ...server.vaults.get(loginVault().id)!, id: NEW });
        const policy = async (extensionVaults: string[], policyVersion: number) => {
          agent.set({ extensionVaults, policyVersion });
          await settle();
        };
        return { c, agent, before, api, shrink, policy };
      }
      const settle = async () => {
        for (let i = 0; i < 5; i += 1) await flush();
      };
      const scopeOf = (id: string) => server.sessions.get(id)!.scope;

      it("外すだけの変更は、解錠中でもロック中でも、承認も操作も無しに済む", async () => {
        for (const unlocked of [true, false]) {
          const { c, before, api, shrink, policy } = await ready(both());
          if (unlocked) expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
          await policy([loginVault().id], 2);
          expect(c.view().status).toBe("locked");
          expect(c.holdsVaultKey(secretVault().id)).toBe(false);
          expect(c.view().notices).toEqual(unlocked ? [AGENT_POLICY_CHANGED] : []);
          expect(c.view().scopeChange).toBeUndefined();
          expect(shrink.calls).toEqual([[loginVault().id]]);
          expect(scopeOf(before.sessionId!)).toEqual([loginVault().id]);
          const { account } = stored();
          expect(account).toMatchObject({ sessionId: before.sessionId, vaultIds: [loginVault().id], agentScope: [loginVault().id] });
          expect(account.scopeShrink).toBeUndefined();
          expect(revoked(before.sessionId!)).toBe(false);
          const res = await call(c, { type: "unlockAgent" });
          expect(res.view.vaults.map((v) => v.id)).toEqual([loginVault().id]);
          expect(res.view.status).toBe("unlocked");
          expect(scopeCalls(api)).toHaveLength(0);
          await call(c, { type: "logout" });
        }
      });

      it("鍵と平文は、縮める要求の応答を待たずに消す", async () => {
        const { c, shrink, policy } = await ready(both());
        await call(c, { type: "unlockAgent" });
        let release: () => void = () => undefined;
        shrink.gate = new Promise((r) => (release = r));
        await policy([loginVault().id], 2);
        expect(shrink.calls).toHaveLength(1);
        expect(c.view()).toMatchObject({ status: "locked", items: [], syncing: true });
        expect(c.holdsVaultKey(secretVault().id)).toBe(false);
        release();
        await settle();
        expect(c.view().syncing).toBe(false);
        expect(stored().account.vaultIds).toEqual([loginVault().id]);
      });

      it("外す変更と増やす変更が重なっても、取りやめ・拒否・期限切れのあとに残りの Vault を解錠できる", async () => {
        for (const late of [false, true]) {
          for (const how of ["cancelBeforeStart", "cancel", "expired", "closed"] as const) {
            const { c, before, shrink, policy } = await ready(both(), expired);
            // `late`：終わらせる直前まで届かない（気づいたとき・始めるとき）
            if (late) shrink.faults.push("network", ...(how === "cancelBeforeStart" ? [] : ["network" as const]));
            await policy([loginVault().id, NEW], 2);
            expect(c.view().scopeChange).toEqual({ state: "needed", signsOut: false });
            if (how !== "cancelBeforeStart") {
              expect((await call(c, { type: "scopeChangeStart" })).view.scopeChange).toEqual({ state: "pending", signsOut: false });
              expect(stored().account.scopeChange?.dropped).toBe(late);
            }
            let last = c;
            if (how === "expired") await poll(c);
            else if (how === "closed") {
              // 途中でブラウザを閉じ、期限のあとに、常駐エージェントにつながらないまま起きる
              platform.session.closeBrowser();
              platform.clock.now = STARTED.expires_at;
              const { connectNative } = platform;
              platform.connectNative = undefined;
              last = new Controller(platform);
              await last.start();
              await settle();
              expect(last.view().status).toBe("locked");
              platform.clock.now = 1_000_000;
              platform.connectNative = connectNative;
            } else await call(c, { type: "scopeChangeCancel" });
            await settle();
            const { account } = stored();
            expect(account, `${how} ${late}`).toMatchObject({ sessionId: before.sessionId, vaultIds: [loginVault().id], scopeDeclined: 2 });
            expect(account.scopeChange).toBeUndefined();
            expect(account.scopeShrink).toBeUndefined();
            expect(scopeOf(before.sessionId!)).toEqual([loginVault().id]);
            expect(revoked(before.sessionId!)).toBe(false);
            const res = await call(last, { type: "unlockAgent" });
            expect(res.view.status, `${how} ${late}`).toBe("unlocked");
            expect(res.view.vaults.map((v) => v.id)).toEqual([loginVault().id]);
            await call(last, { type: "logout" });
          }
        }
      });

      it("届かなければ残す ID とポリシーの版を控え、起き直したあとに、常駐エージェントにつながらなくても送り直す", async () => {
        for (const fault of ["network", "after", () => json(500, { error: "internal" })] as Fault[]) {
          const { c, before, shrink, policy } = await ready(both());
          shrink.faults.push(fault);
          await policy([loginVault().id], 2);
          expect(stored().account.scopeShrink).toEqual({ policyVersion: 2, keep: [loginVault().id] });
          expect(stored().account.vaultIds).toEqual(before.vaultIds);
          expect(c.view().scopeChange).toEqual({ state: "needed", signsOut: false });
          platform.session.closeBrowser();
          platform.connectNative = undefined;
          const c2 = new Controller(platform);
          await c2.start();
          await settle();
          expect(shrink.calls).toHaveLength(2);
          expect(stored().account).toMatchObject({ sessionId: before.sessionId, vaultIds: [loginVault().id], agentScope: [loginVault().id] });
          expect(stored().account.scopeShrink).toBeUndefined();
          expect(revoked(before.sessionId!)).toBe(false);
          await call(c2, { type: "logout" });
        }
      });

      it("定期の確認・解錠・変更の開始でも送り直し、減らすだけなら承認を求めない", async () => {
        for (const how of ["alarm", "unlockAgent", "scopeChangeStart"] as const) {
          const { c, api, shrink, policy } = await ready(both());
          shrink.faults.push("network");
          await policy([loginVault().id], 2);
          if (how === "alarm") await c.onAlarm();
          else expect((await call(c, { type: how })).view.status).toBe(how === "unlockAgent" ? "unlocked" : "locked");
          expect(stored().account.vaultIds, how).toEqual([loginVault().id]);
          expect(c.view().scopeChange).toBeUndefined();
          expect(scopeCalls(api)).toHaveLength(0);
          await call(c, { type: "logout" });
        }
      });

      it("サーバに届かないまま取りやめ・期限切れになっても、ログインを残し、ブラウザを開き直しても送り直して、残りの Vault を解錠できる", async () => {
        const down: Fault[] = ["network", () => json(500, { error: "internal" }), () => new Response("<html></html>", { status: 404 })];
        for (const fault of down) {
          for (const how of ["cancelBeforeStart", "cancel", "expired", "closed"] as const) {
            const name = `${how} ${down.indexOf(fault)}`;
            const { c, before, shrink, policy } = await ready(both(), expired);
            const { connectNative } = platform;
            shrink.faults.push(...Array.from({ length: 50 }, () => fault));
            await policy([loginVault().id, NEW], 2);
            if (how !== "cancelBeforeStart") {
              expect((await call(c, { type: "scopeChangeStart" })).view.scopeChange).toEqual({ state: "pending", signsOut: false });
            }
            let last = c;
            if (how === "expired") await poll(c);
            else if (how === "closed") {
              // 期限のあとに PC を起動し、常駐エージェントにもサーバにもつながる前に起きる
              platform.session.closeBrowser();
              platform.clock.now = STARTED.expires_at;
              platform.connectNative = undefined;
              last = new Controller(platform);
              await last.start();
            } else await call(c, { type: "scopeChangeCancel" });
            await settle();
            expect(last.view().status, name).toBe("locked");
            expect(last.view().notices).toEqual(how === "expired" || how === "closed" ? [SCOPE_CHANGE_EXPIRED] : []);
            expect(revoked(before.sessionId!)).toBe(false);
            expect(platform.local.read(LOCAL_REVOCATIONS)).toBeUndefined();
            const { account } = stored();
            expect(account).toMatchObject({
              sessionId: before.sessionId,
              vaultIds: before.vaultIds,
              scopeDeclined: 2,
              scopeShrink: { policyVersion: 2, keep: [loginVault().id] },
            });
            expect(account.scopeChange).toBeUndefined();
            platform.clock.now = 1_000_000;
            platform.connectNative = connectNative;
            platform.session.closeBrowser();
            shrink.faults.length = 0;
            const c2 = new Controller(platform);
            await c2.start();
            await settle();
            expect(scopeOf(before.sessionId!), name).toEqual([loginVault().id]);
            expect(stored().account.scopeShrink).toBeUndefined();
            expect(c2.view().scopeChange).toEqual({ state: "declined", signsOut: false });
            const res = await call(c2, { type: "unlockAgent" });
            expect(res.view.status, name).toBe("unlocked");
            expect(res.view.vaults.map((v) => v.id)).toEqual([loginVault().id]);
            await call(c2, { type: "logout" });
          }
        }
      });

      it("控えを残して取りやめたあと、つながらないあいだは解錠せず、つながったら縮めてから解錠する", async () => {
        const { c, agent, before, api, shrink, policy } = await ready(both());
        const { connectNative } = platform;
        shrink.faults.push(...Array.from({ length: 50 }, () => "network" as const));
        await policy([loginVault().id], 2);
        await call(c, { type: "scopeChangeCancel" });
        api.respond(() => {
          throw new TypeError("Failed to fetch");
        });
        const refused = async () => {
          const res = await call(c, { type: "unlockAgent" });
          expect(res.ok).toBe(false);
          expect(res.view.status).toBe("locked");
          expect(agent.received.some((m) => m.type === "unlock")).toBe(false);
          expect(revoked(before.sessionId!)).toBe(false);
          expect(stored().account.scopeShrink).toBeDefined();
        };
        // サーバにつながらない
        await refused();
        // 常駐エージェントにもつながらない
        platform.connectNative = () => {
          throw new Error("no host");
        };
        agent.drop();
        await settle();
        await refused();
        platform.connectNative = connectNative;
        shrink.faults.length = 0;
        const res = await call(c, { type: "unlockAgent" });
        expect(res.view.status).toBe("unlocked");
        expect(res.view.vaults.map((v) => v.id)).toEqual([loginVault().id]);
        expect(scopeOf(before.sessionId!)).toEqual([loginVault().id]);
      });

      describe("届かないまま取りやめたあとの再試行（#346）", () => {
        const unsent = { state: "unsent", signsOut: false };
        const retry = (c: Controller) => call(c, { type: "scopeShrinkRetry" });

        /** サーバに届かないまま、ポリシーから Vault を外し、変更を終わらせる。`to` はポリシーの一覧。 */
        async function offline(to: string[], how: "cancel" | "expired" = "cancel") {
          const change = await ready(both(), expired);
          const { c, shrink, policy } = change;
          shrink.faults.push(...Array.from({ length: 50 }, () => "network" as const));
          await policy(to, 2);
          // 取りやめる前は、今までどおり変更を始められる
          expect(c.view().scopeChange).toEqual({ state: "needed", signsOut: false });
          if (how === "expired") {
            await call(c, { type: "scopeChangeStart" });
            await poll(c);
          } else {
            const res = await call(c, { type: "scopeChangeCancel" });
            expect(res.view.scopeChange).toEqual(unsent);
          }
          expect(c.view().scopeChange).toEqual(unsent);
          return change;
        }

        it("取りやめ・期限切れのあとは届いていないことを出し、再試行が済んだら、残りの Vault を解錠できる", async () => {
          for (const how of ["cancel", "expired"] as const) {
            for (const added of [false, true]) {
              const { c, agent, before, api, shrink } = await offline(added ? [loginVault().id, NEW] : [loginVault().id], how);
              // まだ届かない：そのことを返し、何も変えない
              const kept = stored().account;
              expect(await retry(c)).toMatchObject({ ok: false, error: SHRINK_RETRY_FAILED, view: { status: "locked", scopeChange: unsent } });
              expect(stored().account).toEqual(kept);
              expect(revoked(before.sessionId!)).toBe(false);
              expect((await call(c, { type: "unlockAgent" })).view.status).toBe("locked");
              expect(agent.received.some((m) => m.type === "unlock")).toBe(false);
              await call(c, { type: "scopeChangeCancel" });

              shrink.faults.length = 0;
              const started = scopeCalls(api).length;
              const res = await retry(c);
              expect(res.ok).toBe(true);
              expect(res.view.status).toBe("locked");
              expect(res.view.scopeChange).toEqual(added ? { state: "declined", signsOut: false } : undefined);
              expect(scopeOf(before.sessionId!)).toEqual([loginVault().id]);
              // 再試行では、承認を求めない
              expect(scopeCalls(api)).toHaveLength(started);
              const unlocked = await call(c, { type: "unlockAgent" });
              expect(unlocked.view.vaults.map((v) => v.id)).toEqual([loginVault().id]);
              expect(c.holdsVaultKey(secretVault().id)).toBe(false);
              await call(c, { type: "logout" });
            }
          }
        });

        it("起き直しても表示を続け、何も押さなくても、接続できれば定期の確認で片付く。そのあとの再試行は何もしない", async () => {
          const { before, shrink } = await offline([loginVault().id]);
          const c = new Controller(platform);
          await c.start();
          await settle();
          expect(c.view().scopeChange).toEqual(unsent);
          shrink.faults.length = 0;
          await c.onAlarm();
          expect(c.view().scopeChange).toBeUndefined();
          expect(scopeOf(before.sessionId!)).toEqual([loginVault().id]);
          const sent = shrink.calls.length;
          expect((await retry(c)).ok).toBe(true);
          expect(shrink.calls).toHaveLength(sent);
        });

        it("前の版が書いた控え（取りやめた印が無い）も読み、もう一度取りやめると、届いていないことを出す", async () => {
          const { shrink } = await offline([loginVault().id]);
          const { account } = stored();
          await platform.local.set({ [LOCAL_ACCOUNT]: { ...account, scopeShrink: { policyVersion: 2, keep: [loginVault().id] } } });
          const c = new Controller(platform);
          await c.start();
          await settle();
          expect(c.view().scopeChange).toEqual({ state: "needed", signsOut: false });
          expect((await call(c, { type: "scopeChangeCancel" })).view.scopeChange).toEqual(unsent);
          shrink.faults.length = 0;
          expect((await retry(c)).view.scopeChange).toBeUndefined();
        });

        it("再試行がサーバに断られても、それだけではログアウトにせず、取りやめるとログアウトすることを出す", async () => {
          const { c, before, shrink } = await offline([loginVault().id]);
          shrink.faults.splice(0, 50, () => json(404, { error: "not_found" }));
          const res = await retry(c);
          expect(res.ok).toBe(true);
          expect(res.view).toMatchObject({ status: "locked", scopeChange: { state: "needed", signsOut: true } });
          await settle();
          expect(revoked(before.sessionId!)).toBe(false);
          expect(stored().account.sessionId).toBe(before.sessionId);
        });

        it("ポリシーの一覧がまた変わったら、その一覧に合わせた表示に替える", async () => {
          for (const [to, expected] of [
            [both(), undefined],
            [[], { state: "needed", signsOut: true, empty: true }],
            [[NEW], { state: "needed", signsOut: true }],
          ] as const) {
            const { c, before, policy } = await offline([loginVault().id]);
            await policy([...to], 3);
            expect(c.view().scopeChange).toEqual(expected);
            // 前の表示のまま押されても、ログアウトにも、エラーにもしない
            const res = await retry(c);
            expect(res.ok).toBe(true);
            expect(res.view.scopeChange).toEqual(expected);
            expect(revoked(before.sessionId!)).toBe(false);
            await call(c, { type: "logout" });
          }
        });

        it("再試行を送っているあいだにログアウトしたら、アカウントを戻さない", async () => {
          const { c, shrink } = await offline([loginVault().id]);
          shrink.faults.length = 0;
          let release = () => {};
          shrink.gate = new Promise<void>((r) => (release = r));
          const sent = shrink.calls.length;
          const retrying = retry(c);
          await vi.waitFor(() => expect(shrink.calls.length).toBeGreaterThan(sent));
          await call(c, { type: "logout" });
          release();
          expect((await retrying).ok).toBe(false);
          expect(c.view().status).toBe("signedOut");
          expect(platform.local.read(LOCAL_ACCOUNT)).toBeUndefined();
        });
      });

      it("未確定のセッションを確定できないまま取りやめても、ログインを残し、確定してから縮める", async () => {
        const { c, before, shrink, policy } = await ready(both(), (ids) => json(200, issued(ids)));
        await policy([...both(), NEW], 2);
        await call(c, { type: "scopeChangeStart" });
        for (let i = 0; i < 4; i += 1) server.failNext(isCheckpoint, "network");
        await poll(c);
        await policy([loginVault().id], 3);
        expect(c.view().scopeChange).toEqual({ state: "needed", signsOut: false });
        const res = await call(c, { type: "scopeChangeCancel" });
        expect(res.view.status).toBe("locked");
        expect(stored().account).toMatchObject({
          sessionId: "ext-session-issued",
          scopeShrink: { policyVersion: 3, keep: [loginVault().id] },
          unconfirmed: { previous: { sessionId: before.sessionId } },
        });
        expect(shrink.calls).toEqual([]);
        expect(revoked("ext-session-issued") || revoked(before.sessionId!)).toBe(false);
        await c.onAlarm();
        await c.onAlarm();
        expect(shrink.calls).toHaveLength(1);
        expect(stored().account).toMatchObject({ sessionId: "ext-session-issued", vaultIds: [loginVault().id] });
        await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
        expect((await call(c, { type: "unlockAgent" })).view.vaults.map((v) => v.id)).toEqual([loginVault().id]);
      });

      it("控えがあっても、サーバに断られたときと、残す Vault が無くなったときは、取りやめでログアウトにする", async () => {
        for (const how of ["refused", "empty", "others"] as const) {
          const { c, before, shrink, policy } = await ready(both());
          shrink.faults.push("network", () => json(404, { error: "not_found" }));
          await policy([loginVault().id], 2);
          expect(stored().account.scopeShrink).toBeDefined();
          if (how !== "refused") await policy(how === "empty" ? [] : [NEW], 3);
          // まだ届いていなければ、押すと断られることは分からない
          expect(c.view().scopeChange?.signsOut).toBe(how !== "refused");
          const res = await call(c, { type: "scopeChangeCancel" });
          expect(res.view, how).toMatchObject({ status: "needsLogin", notices: [SCOPE_CHANGE_SIGNED_OUT] });
          await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
          await call(c, { type: "logout" });
        }
      });

      it("終わらせるために縮めているあいだにポリシーがまた変わっても、ログアウトにせず、もう一度縮める", async () => {
        const [a, b] = both() as [string, string];
        const extra = [NEW, "vault-2", "vault-3", "vault-4"];
        // 2 つ目は、縮めるたびに 1 つずつ外れ、繰り返しの上限を超える場合
        for (const lists of [[[a, b], [a]], [[a, b, ...extra.slice(0, 3)], [a, b, ...extra.slice(0, 2)], [a, b, NEW], [a, b], [a]]]) {
          for (const id of extra) server.vaults.set(id, { ...server.vaults.get(a)!, id });
          const from = lists.length === 2 ? [a, b, NEW] : [a, b, ...extra];
          const { c, agent, before, shrink, policy } = await ready(from);
          shrink.faults.push("network");
          await policy(lists[0]!, 2);
          for (const [i, next] of lists.slice(1).entries()) {
            shrink.faults.push(() => {
              // サーバでは縮み、応答が届く前にポリシーが変わる
              const keep = shrink.calls.at(-1)!;
              server.sessions.get(before.sessionId!)!.scope = keep;
              agent.set({ extensionVaults: next, policyVersion: 3 + i });
              return json(200, { vault_ids: keep });
            });
          }
          const res = await call(c, { type: "scopeChangeCancel" });
          expect(res.view.status).toBe("locked");
          await settle();
          expect(c.view().notices).toEqual([]);
          expect(revoked(before.sessionId!)).toBe(false);
          expect(shrink.calls).toHaveLength(lists.length + 1);
          expect(scopeOf(before.sessionId!)).toEqual([a]);
          expect(stored().account).toMatchObject({ sessionId: before.sessionId, vaultIds: [a] });
          expect((await call(c, { type: "unlockAgent" })).view.vaults.map((v) => v.id)).toEqual([a]);
          await call(c, { type: "logout" });
        }
      });

      it("控えを残して終わらせたあとに断られたら、自動では失効させず、変更を始める前と同じ扱いにする", async () => {
        const { c, agent, before, shrink, policy } = await ready(both());
        shrink.faults.push("network", "network", () => json(404, { error: "not_found" }));
        await policy([loginVault().id], 2);
        await call(c, { type: "scopeChangeCancel" });
        for (let i = 0; i < 3; i += 1) await c.onAlarm();
        expect(shrink.calls).toHaveLength(3);
        expect(stored().account.scopeShrink).toBeUndefined();
        expect(revoked(before.sessionId!)).toBe(false);
        expect(c.view()).toMatchObject({ status: "locked", notices: [], scopeChange: { state: "needed", signsOut: true } });
        // 外れた Vault は開かず、承認に進む
        expect((await call(c, { type: "unlockAgent" })).view.scopeChange).toEqual({ state: "pending", signsOut: true });
        expect(agent.received.some((m) => m.type === "unlock")).toBe(false);
        expect((await call(c, { type: "scopeChangeCancel" })).view.status).toBe("needsLogin");
      });

      it("送り直す前にポリシーの一覧が戻っていたら、控えを捨てて送らない", async () => {
        const { agent, before, shrink, policy } = await ready(both());
        shrink.faults.push("network");
        await policy([loginVault().id], 2);
        platform.session.closeBrowser();
        agent.set({ extensionVaults: both(), policyVersion: 3 });
        const c2 = new Controller(platform);
        await c2.start();
        await settle();
        expect(shrink.calls).toHaveLength(1);
        expect(stored().account.scopeShrink).toBeUndefined();
        expect(stored().account.vaultIds).toEqual(before.vaultIds);
        expect((await call(c2, { type: "unlockAgent" })).view.vaults).toHaveLength(2);
      });

      it("API の無いサーバでは、1 回だけ送って覚え、取りやめたときの扱いは変えない", async () => {
        for (const status of [404, 403]) {
          const { c, before, shrink, policy } = await ready(both());
          shrink.faults.push(...Array.from({ length: 9 }, () => () => json(status, { error: status === 404 ? "not_found" : "out_of_scope" })));
          await policy([loginVault().id], 2);
          for (let i = 0; i < 3; i += 1) await c.onAlarm();
          expect(shrink.calls).toHaveLength(1);
          expect(stored().account.scopeShrink).toBeUndefined();
          expect(c.view().scopeChange).toEqual({ state: "needed", signsOut: true });
          expect((await call(c, { type: "scopeChangeStart" })).view.scopeChange?.state).toBe("pending");
          const res = await call(c, { type: "scopeChangeCancel" });
          expect(res.view.notices).toEqual([SCOPE_CHANGE_SIGNED_OUT]);
          await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
          expect(shrink.calls).toHaveLength(1);
          await call(c, { type: "logout" });
        }
      });

      it("プロキシなどが返した 400・403・404 では、API が無いとみなさず、控えを残して送り直す", async () => {
        for (const status of [400, 403, 404]) {
          const { c, before, shrink, policy } = await ready(both());
          shrink.faults.push(() => new Response("<html></html>", { status, headers: { "Content-Type": "text/html" } }));
          await policy([loginVault().id], 2);
          expect(stored().account.scopeShrink, `${status}`).toEqual({ policyVersion: 2, keep: [loginVault().id] });
          await c.onAlarm();
          expect(shrink.calls).toHaveLength(2);
          expect(stored().account).toMatchObject({ sessionId: before.sessionId, vaultIds: [loginVault().id] });
          await call(c, { type: "logout" });
        }
      });

      it("外れた Vault がポリシーに戻っていたら、期限が切れてもログアウトにしない", async () => {
        const noApi = () => json(404, { error: "not_found" });
        for (const [name, faults] of [["控えあり", ["network", "network"]], ["控えなし", [noApi]]] as [string, Fault[]][]) {
          for (const when of ["待っているあいだ", "起き直したあと", "期限のあと"]) {
            const { c, agent, before, shrink, policy } = await ready(both());
            shrink.faults.push(...faults);
            await policy([loginVault().id, NEW], 2);
            await call(c, { type: "scopeChangeStart" });
            expect(stored().account.scopeChange?.dropped).toBe(true);
            const back = { extensionVaults: [...both(), NEW], policyVersion: 3 };
            if (when === "待っているあいだ") {
              agent.set(back);
              await settle();
              expect(c.view().agentPasskeyPending).toBeDefined();
            }
            platform.session.closeBrowser();
            if (when === "起き直したあと") {
              agent.set(back);
              await new Controller(platform).start();
              await settle();
              platform.session.closeBrowser();
            }
            // 期限のあとに起きる。ほかの場合は、常駐エージェントの状態が届かない
            platform.clock.now = STARTED.expires_at;
            if (when === "期限のあと") agent.set(back);
            else platform.connectNative = undefined;
            const last = new Controller(platform);
            await last.start();
            await settle();
            expect(last.view().status, `${name} ${when}`).toBe("locked");
            expect(stored().account).toMatchObject({ sessionId: before.sessionId, vaultIds: before.vaultIds });
            expect(stored().account.scopeChange).toBeUndefined();
            expect(revoked(before.sessionId!)).toBe(false);
            platform.clock.now = 1_000_000;
            await call(last, { type: "logout" });
          }
        }
      });

      it("残す Vault が 1 つも無ければ、ロック中に一覧が空で届いても、セッションも範囲も変えない", async () => {
        for (const [list, version] of [[[], 0], [["vault-of-another-account"], 2]] as [string[], number][]) {
          const { c, before, shrink, policy } = await ready(both());
          await policy(list, version);
          for (let i = 0; i < 2; i += 1) await c.onAlarm();
          await call(c, { type: "getState" });
          expect(shrink.calls).toEqual([]);
          expect(stored().account).toEqual(before);
          expect(revoked(before.sessionId!)).toBe(false);
          expect(c.view().status).toBe("locked");
          // 常駐サービスの入れ直しが済み、一覧が戻れば、そのまま解錠できる
          await policy(both(), 1);
          expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
          await call(c, { type: "logout" });
        }
      });

      it("サーバが empty_scope を返しても、失効させず、同じポリシーの版では送り直さない", async () => {
        const { c, before, shrink, policy } = await ready(both());
        shrink.faults.push(() => json(400, { error: "empty_scope" }));
        await policy([loginVault().id], 2);
        await c.onAlarm();
        expect(shrink.calls).toHaveLength(1);
        expect(stored().account).toEqual(before);
        expect(revoked(before.sessionId!)).toBe(false);
        await policy([loginVault().id], 3);
        expect(shrink.calls).toHaveLength(2);
        expect(stored().account.vaultIds).toEqual([loginVault().id]);
      });

      it("縮めるのに失敗したまま承認を始めたら、定期の確認では縮めず、確認コードを残して承認を受け取る", async () => {
        let approved = false;
        const target = [loginVault().id, NEW];
        const { c, before, shrink, policy } = await ready(both(), (ids) =>
          shrink.requestCleared ? expired() : approved ? json(200, issued(ids)) : null);
        shrink.faults.push("network", "network");
        await policy(target, 2);
        await call(c, { type: "scopeChangeStart" });
        expect(shrink.calls).toHaveLength(2);
        // 起き直しても、待ちを戻してから判定する
        const c2 = new Controller(platform);
        for (const controller of [c, c2]) {
          await controller.onAlarm();
          await settle();
          await call(controller, { type: "unlockAgent" });
          expect(controller.view().agentPasskeyPending?.userCode).toBe("ABCD-EFGH");
        }
        // つなぎが切れていても、控えを送らない
        platform.connectNative = undefined;
        const c3 = new Controller(platform);
        await c3.onAlarm();
        await settle();
        expect(shrink.calls).toHaveLength(2);
        approved = true;
        await c3.onAlarm();
        await settle();
        expect(stored().account).toMatchObject({ sessionId: "ext-session-issued", vaultIds: target });
        expect(stored().account.scopeShrink).toBeUndefined();
        expect(shrink.calls).toHaveLength(2);
        await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
      });

      it("待っているあいだにポリシーの版が変わったら、要求を取り消してから縮める", async () => {
        const { c, before, api, shrink, policy } = await ready(both());
        shrink.faults.push("network", "network");
        await policy([loginVault().id, NEW], 2);
        await call(c, { type: "scopeChangeStart" });
        let cancelledFirst = false;
        shrink.faults.push(() => {
          cancelledFirst = api.calls.at(-1)?.path === "/auth/extension-approvals/cancel";
          return json(500, { error: "internal" });
        });
        await policy([loginVault().id, NEW], 3);
        expect(cancelledFirst).toBe(true);
        expect(c.view().agentPasskeyPending).toBeUndefined();
        expect(stored().account.scopeChange).toBeUndefined();
        expect(platform.session.read(SESSION_AGENT_APPROVAL)).toBeUndefined();
        await c.onAlarm();
        expect(stored().account.vaultIds).toEqual([loginVault().id]);
        expect(revoked(before.sessionId!)).toBe(false);
        expect(c.view().scopeChange).toEqual({ state: "needed", signsOut: false });
      });

      it("範囲に無い Vault を足す要求を待つあいだに、その Vault が外れたら、要求を取り消す", async () => {
        const { c, before, api, shrink, policy } = await ready([loginVault().id]);
        await policy(both(), 2);
        await call(c, { type: "scopeChangeStart" });
        await policy([loginVault().id], 3);
        expect(api.calls.at(-1)?.path).toBe("/auth/extension-approvals/cancel");
        expect(shrink.calls).toEqual([]);
        expect(c.view().agentPasskeyPending).toBeUndefined();
        expect(c.view().scopeChange).toBeUndefined();
        expect(stored().account.sessionId).toBe(before.sessionId);
        expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
      });

      it("取り消しが間に合わず承認されたら、受け取ったあとに縮める", async () => {
        const { c, agent, before, shrink, policy } = await ready([loginVault().id], (ids) => {
          // 問い合わせの応答と入れ違いに、足そうとした Vault が外れる
          agent.set({ extensionVaults: [loginVault().id], policyVersion: 3 });
          return json(200, issued(ids));
        });
        await policy(both(), 2);
        await call(c, { type: "scopeChangeStart" });
        await c.onAlarm();
        await settle();
        expect(shrink.calls).toEqual([[loginVault().id]]);
        expect(scopeOf("ext-session-issued")).toEqual([loginVault().id]);
        expect(stored().account).toMatchObject({ sessionId: "ext-session-issued", vaultIds: [loginVault().id], agentScope: [loginVault().id] });
        expect(revoked("ext-session-issued")).toBe(false);
        await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
        expect(c.view().scopeChange).toBeUndefined();
      });

      it("最初の要求が済んでいないセッションは、確定するまで縮めない", async () => {
        const { c, before, shrink, policy } = await ready([loginVault().id], (ids) => json(200, issued(ids)));
        await policy(both(), 2);
        await call(c, { type: "scopeChangeStart" });
        server.failNext(isCheckpoint, "network");
        server.failNext(isCheckpoint, "network");
        await poll(c);
        await policy([loginVault().id], 3);
        expect(stored().account.unconfirmed).toBeDefined();
        expect(shrink.calls).toEqual([]);
        expect(stored().account.scopeShrink).toEqual({ policyVersion: 3, keep: [loginVault().id] });
        await c.onAlarm();
        expect(stored().account.unconfirmed).toBeUndefined();
        expect(shrink.calls).toHaveLength(1);
        expect(stored().account).toMatchObject({ sessionId: "ext-session-issued", vaultIds: [loginVault().id] });
        await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
        expect(server.requests.some((r) => r.path.endsWith("/auth/logout") && JSON.stringify(r.headers).includes("access-issued"))).toBe(false);
      });

      it("最初の要求が 401 で前のセッションに戻ったら、前のセッションを縮める", async () => {
        const { c, before, shrink, policy } = await ready(both(), (ids) => json(200, issued(ids)));
        await policy([...both(), NEW], 2);
        await call(c, { type: "scopeChangeStart" });
        server.failNext(isCheckpoint, "network");
        await poll(c);
        server.sessions.get("ext-session-issued")!.revoked = true;
        await policy([loginVault().id], 3);
        expect(shrink.calls).toEqual([[loginVault().id]]);
        expect(stored().account).toMatchObject({ sessionId: before.sessionId, vaultIds: [loginVault().id] });
        expect(scopeOf(before.sessionId!)).toEqual([loginVault().id]);
        expect(revoked(before.sessionId!)).toBe(false);
      });

      it("版の番号が取りやめたときと重なっても、外れた Vault に気づく", async () => {
        const { c, shrink, policy } = await ready(both());
        await policy([...both(), NEW], 2);
        await call(c, { type: "scopeChangeCancel" });
        expect(c.view().scopeChange?.state).toBe("declined");
        shrink.faults.push("network", "network");
        await policy([loginVault().id], 2);
        expect(c.view().scopeChange).toEqual({ state: "needed", signsOut: false });
        expect((await call(c, { type: "unlockAgent" })).view.scopeChange?.state).toBe("pending");
      });

      it("縮めているあいだのログアウトでは記録を戻さず、ロックでは範囲だけを替える", async () => {
        for (const type of ["logout", "lock"] as const) {
          const { c, before, shrink, policy } = await ready(both());
          let release: () => void = () => undefined;
          shrink.gate = new Promise((r) => (release = r));
          await policy([loginVault().id], 2);
          expect(shrink.calls).toHaveLength(1);
          const other = call(c, { type });
          await settle();
          release();
          await other;
          await settle();
          if (type === "logout") {
            expect(platform.local.read(LOCAL_ACCOUNT)).toBeUndefined();
            expect(platform.session.read(SESSION_ACCESS_TOKEN)).toBeUndefined();
            expect(c.view()).toMatchObject({ status: "signedOut", notices: [], syncing: false });
            await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
          } else {
            expect(c.view().status).toBe("locked");
            expect(stored().account.vaultIds).toEqual([loginVault().id]);
            await call(c, { type: "logout" });
          }
        }
      });

      it("控えを書いているあいだに別のログインが始まっても、新しい記録を古い範囲で上書きしない", async () => {
        const { c, agent, before, shrink, policy } = await ready(both());
        shrink.faults.push("network");
        await policy([loginVault().id], 2);
        const login = agentLogin(c);
        const alarm = c.onAlarm();
        agent.set({ extensionVaults: both(), policyVersion: 3 });
        await Promise.all([login, alarm]);
        await settle();
        const { account } = stored();
        expect(account.sessionId).not.toBe(before.sessionId);
        expect(account.scopeShrink).toBeUndefined();
        expect([...account.vaultIds].sort()).toEqual([...scopeOf(account.sessionId!)!].sort());
      });

      it("アクセストークンが切れていて、リフレッシュが通信の失敗でも、ログアウトにせずに送り直す", async () => {
        const { c, before, shrink, policy } = await ready(both());
        server.expireAccessTokens();
        server.failNext(isRefresh, "network");
        await policy([loginVault().id], 2);
        expect(c.view().status).toBe("locked");
        expect(stored().account.scopeShrink).toBeDefined();
        await c.onAlarm();
        expect(stored().account).toMatchObject({ sessionId: before.sessionId, vaultIds: [loginVault().id] });
        expect(shrink.calls).toHaveLength(1);
        expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
      });

      it("セッションが失効していたら、ログインし直してもらう", async () => {
        const { c, before, policy } = await ready(both());
        server.sessions.get(before.sessionId!)!.revoked = true;
        await policy([loginVault().id], 2);
        expect(c.view()).toMatchObject({ status: "needsLogin", notices: [SESSION_EXPIRED] });
      });
    });

    describe("拡張だけで解錠する形からの切り替え（9-5 #31）", () => {
      const poll = (c: Controller) => call(c, { type: "agentPasskeyPoll", pendingId: "pending-1", pollSecret: "poll-secret-1" });
      const unlock = (c: Controller) => call(c, { type: "unlock", password: PASSWORD, secretKey: null });
      const snapshot = () => ({ local: platform.local.read(LOCAL_ACCOUNT), unlock: platform.session.read(SESSION_UNLOCK) });
      const disk = () => JSON.stringify(platform.local.read(LOCAL_ACCOUNT));
      const secretInDisk = () => /"secretKey":\[/.test(disk());

      /** ログイン情報の Vault を選んで、拡張だけで解錠した形から始める。常駐エージェントは、そのあとに入れた。 */
      async function standalone(
        policy: string[],
        pollResult?: (vaultIds: string[]) => globalThis.Response | null,
      ): Promise<Change> {
        platform.connectNative = undefined;
        const c = new Controller(platform);
        await signIn(c);
        await flush();
        const before = stored().account;
        expect(before.agent).toBeUndefined();
        const api = scopeChangeApi(pollResult);
        return { c, agent: agentFor(policy), before, api };
      }

      /** ポップアップを開き、確かめが終わったあとの表示を返す。 */
      async function open(c: Controller): Promise<Response["view"]> {
        await call(c, { type: "getState" });
        await flush();
        return c.view();
      }

      /** 案内を出し、切り替えを選んで、承認を待っている状態にする。 */
      async function waiting(pollResult?: (vaultIds: string[]) => globalThis.Response | null): Promise<Change> {
        const change = await standalone([loginVault().id, secretVault().id], pollResult);
        expect((await open(change.c)).agentSwitch).toBe("available");
        const res = await call(change.c, { type: "agentSwitchStart" });
        expect(res.ok).toBe(true);
        expect(res.view.agentSwitch).toBe("pending");
        return change;
      }

      /** 元の形のまま、マスターパスワードで解錠できる。 */
      async function expectStandalone(c: Controller, before: Change["before"]): Promise<void> {
        expect(stored().account).toMatchObject({ sessionId: before.sessionId, vaultIds: before.vaultIds, secretKey: before.secretKey });
        expect(stored().account.agent).toBeUndefined();
        expect(revoked(before.sessionId!)).toBe(false);
        await call(c, { type: "lock" });
        const res = await unlock(c);
        expect(res.ok).toBe(true);
        expect(res.view).toMatchObject({ status: "unlocked", agent: null });
        expect(res.view.items.map((i) => i.title)).toEqual(["Example"]);
      }

      it("ポップアップを開いたときと、ロックを解除するときに、ポリシーの一覧に気づいて案内する", async () => {
        for (const locked of [false, true]) {
          const { c, agent } = await standalone([secretVault().id]);
          if (locked) await call(c, { type: "lock" });
          expect(agent.connects).toBe(0);
          expect((await open(c)).agentSwitch).toBe("available");
          await call(c, { type: "logout" });
        }
        const { c, agent } = await standalone([secretVault().id]);
        await call(c, { type: "lock" });
        expect(agent.connects).toBe(0);
        expect((await unlock(c)).view.status).toBe("unlocked");
        await flush();
        expect(c.view().agentSwitch).toBe("available");
      });

      it("一覧が空なら、つなぎを閉じて案内しない。つなげなければ案内しない。どちらも今の形のまま使える", async () => {
        const { c, agent, before } = await standalone([]);
        expect((await open(c)).agentSwitch).toBeUndefined();
        expect(agent.connects).toBe(1);
        expect(agent.connected).toBe(false);
        expect(c.view().agentChecking).toBeUndefined();
        // 読み直しが続いても、すぐにはつなぎ直さない
        await open(c);
        expect(agent.connects).toBe(1);
        agent.unavailable = true;
        platform.clock.now += 10_000;
        expect((await open(c)).agentSwitch).toBeUndefined();
        expect(agent.connects).toBe(2);
        await expectStandalone(c, before);
        // あとから一覧に Vault が入ったら、次に開いたときに気づく
        agent.unavailable = false;
        agent.state.extensionVaults = [loginVault().id];
        platform.clock.now += 10_000;
        expect((await open(c)).agentSwitch).toBe("available");
        // つないでいるあいだに一覧が空になったら、案内を消してつなぎを閉じる
        agent.set({ extensionVaults: [], policyVersion: 2 });
        await flush();
        expect(c.view().agentSwitch).toBeUndefined();
        expect(agent.connected).toBe(false);
        expect(c.view().status).toBe("unlocked");
      });

      it("常駐エージェントの応答が遅くても、表示とマスターパスワードでの解錠を待たせない", async () => {
        const { c, agent, before } = await standalone([loginVault().id]);
        agent.silent = true;
        await call(c, { type: "lock" });
        // 状態は届かず、待ちの時間切れも来ない。どこかで待っていれば、このテストは終わらない
        vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
        const res = await call(c, { type: "getState" });
        expect(res.view).toMatchObject({ status: "locked", agentChecking: true });
        expect(res.view.agentSwitch).toBeUndefined();
        await expectStandalone(c, before);
        expect(c.view().agentChecking).toBe(true);
      });

      it("案内を出しただけでは、鍵・範囲・セッション・保存したものを変えず、ポリシーから Vault が外れてもロックも縮小もしない", async () => {
        const { c, agent, before, api } = await standalone([loginVault().id]);
        const kept = snapshot();
        expect((await open(c)).agentSwitch).toBe("available");
        server.requests.length = 0;
        agent.set({ extensionVaults: [secretVault().id], policyVersion: 2 });
        await flush();
        agent.set({ locked: true, unlockGeneration: null, lockEpoch: 2 });
        await flush();
        await c.onAlarm();
        agent.drop();
        await flush();
        expect(snapshot()).toEqual(kept);
        expect(c.view()).toMatchObject({ status: "unlocked", notices: [] });
        expect(c.view().scopeChange).toBeUndefined();
        expect(c.holdsVaultKey(loginVault().id)).toBe(true);
        expect(server.requests.filter((r) => r.path.includes("shrink") || r.path.endsWith("/auth/logout"))).toEqual([]);
        expect(api.calls).toEqual([]);
        expect(server.sessions.get(before.sessionId!)!.scope).toEqual([loginVault().id]);
      });

      it("範囲の Vault の一部だけがポリシーに無くても、この形では縮めず、すべて解錠できる", async () => {
        platform.connectNative = undefined;
        // 範囲は、サーバと同じく ID の順に並ぶ
        const both = [loginVault().id, secretVault().id].sort();
        const c = new Controller(platform);
        await call(c, loginRequest());
        await call(c, { type: "select", vaultIds: both });
        const { sessionId } = stored().account;
        const agent = agentFor(both);
        expect((await open(c)).agentSwitch).toBe("available");
        server.requests.length = 0;
        agent.set({ extensionVaults: [loginVault().id], policyVersion: 2 });
        await flush();
        await c.onAlarm();
        await flush();
        expect(c.view().status).toBe("unlocked");
        expect(server.requests.some((r) => r.path.includes("shrink"))).toBe(false);
        expect(server.sessions.get(sessionId!)!.scope).toEqual(both);
        await call(c, { type: "lock" });
        expect((await unlock(c)).view.vaults.map((v) => v.state)).toEqual(["ok", "ok"]);
        expect(stored().account).toMatchObject({ sessionId, vaultIds: both });
        expect(stored().account.scopeShrink).toBeUndefined();
      });

      it("承認を待つあいだは解錠したまま使え、承認されて最初の要求が済んだら Secret Key と鍵を消す", async () => {
        const both = [loginVault().id, secretVault().id];
        let approved = false;
        const { c, before, api } = await waiting((ids) => (approved ? json(200, issued(ids)) : null));
        expect(scopeCalls(api)).toHaveLength(1);
        expect(scopeCalls(api)[0]!.body.vault_ids).toEqual(both);
        await poll(c);
        // 済む前は、どちらも残る
        expect(c.view().status).toBe("unlocked");
        expect(stored().account).toEqual(before);
        expect(stored().unlock?.vaultKeys[loginVault().id]).toBeDefined();

        approved = true;
        const release = server.hold(isCheckpoint);
        const polling = poll(c);
        await vi.waitFor(() => expect(server.requests.some((r) => isCheckpoint(r.method, r.path))).toBe(true));
        await flush();
        // 最初の要求が済むまでは、前の記録を Secret Key ごと控えに残す
        expect(stored().account).toMatchObject({ agent: true, secretKey: null, unconfirmed: { previous: before } });
        expect(revoked(before.sessionId!)).toBe(false);
        release();
        const res = await polling;
        expect(res.ok && res.agentPasskeyPollStatus).toBe("issued");
        expect(res.view).toMatchObject({ status: "locked", agent: "connected", secretKeyStored: false });
        expect(res.view.agentSwitch).toBeUndefined();
        expect(stored().account).toMatchObject({ agent: true, secretKey: null, vaultIds: both, agentScope: both, sessionId: "ext-session-issued" });
        expect(stored().account.unconfirmed).toBeUndefined();
        expect(secretInDisk()).toBe(false);
        expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
        await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
        const unlocked = await call(c, { type: "unlockAgent" });
        expect(unlocked.view.status).toBe("unlocked");
        expect(unlocked.view.vaults.map((v) => v.id)).toEqual(both);
        expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
      });

      it("サーバが「範囲は変わらない」と返したら、承認なしで、今のセッションのまま切り替える", async () => {
        const list = [loginVault().id, "vault-of-another-account"];
        const { c, before } = await standalone(list);
        await open(c);
        const res = await call(c, { type: "agentSwitchStart" });
        expect(res.ok).toBe(true);
        expect(res.view).toMatchObject({ status: "locked", agent: "connected" });
        expect(res.view.agentPasskeyPending).toBeUndefined();
        expect(stored().account).toMatchObject({
          agent: true,
          sessionId: before.sessionId,
          vaultIds: [loginVault().id],
          agentScope: list,
          scopeMissing: { policyVersion: 1, ids: ["vault-of-another-account"] },
        });
        expect(secretInDisk()).toBe(false);
        expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
        expect(revoked(before.sessionId!)).toBe(false);
        // 前に開いたポップアップから、もう一度押しても何もしない
        await call(c, { type: "agentSwitchStart" });
        expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
      });

      it("ポリシーの Vault がどれも別のアカウントのものなら、何も変えず、同じポリシーの版では案内しない", async () => {
        const { c, agent, before } = await standalone(["vault-of-another-account"]);
        await open(c);
        const res = await call(c, { type: "agentSwitchStart" });
        expect(res.ok).toBe(false);
        if (!res.ok) expect(res.error).toBe(AGENT_NO_VAULT);
        expect(res.view.status).toBe("unlocked");
        expect(res.view.agentSwitch).toBeUndefined();
        await expectStandalone(c, before);
        agent.set({ policyVersion: 2 });
        await flush();
        expect(c.view().agentSwitch).toBe("available");
      });

      it("取りやめ・拒否・期限切れのあとは、保存したものを変えずに今の形へ戻り、もう一度始められる", async () => {
        for (const end of ["cancel", "cancelPending", "expired", "alarm"] as const) {
          const { c, before, api } = await waiting(() => (end === "cancel" || end === "cancelPending" ? null : json(410, { error: "gone" })));
          const kept = snapshot();
          if (end === "cancel") await call(c, { type: "scopeChangeCancel" });
          else if (end === "cancelPending") await call(c, { type: "agentPasskeyCancel", pendingId: "pending-1", pollSecret: "poll-secret-1" });
          else if (end === "expired") expect(await poll(c)).toMatchObject({ ok: true, agentPasskeyPollStatus: "expired" });
          else await c.onAlarm();
          const cancelled = end === "cancel" || end === "cancelPending";
          expect(c.view().notices).toEqual(cancelled ? [] : [SCOPE_CHANGE_EXPIRED]);
          expect(api.calls.some((r) => r.path.endsWith("/cancel"))).toBe(cancelled);
          expect(c.view()).toMatchObject({ status: "unlocked", agentSwitch: "available" });
          expect(snapshot()).toEqual(kept);
          await expectStandalone(c, before);
          expect((await call(c, { type: "agentSwitchStart" })).view.agentSwitch).toBe("pending");
          await call(c, { type: "logout" });
        }
      });

      it("始めるときの通信の失敗では、アクセストークンが切れていても、セッションも鍵も残す", async () => {
        const { c, before, api } = await standalone([secretVault().id]);
        await open(c);
        const kept = snapshot();
        api.respond(() => {
          throw new TypeError("network");
        });
        expect((await call(c, { type: "agentSwitchStart" })).ok).toBe(false);
        expect(snapshot()).toEqual(kept);
        // 401 のあと、リフレッシュも届かない
        api.respond(() => json(401, { error: "unauthorized" }));
        const fetchNow = globalThis.fetch;
        let offline = true;
        vi.stubGlobal("fetch", (input: string, init?: RequestInit) => {
          if (offline && input.endsWith("/auth/refresh")) return Promise.reject(new TypeError("network"));
          return fetchNow(input, init);
        });
        const res = await call(c, { type: "agentSwitchStart" });
        expect(res).toMatchObject({ ok: false, error: "サーバに接続できません。" });
        expect(res.view.status).toBe("unlocked");
        expect(snapshot()).toEqual(kept);
        offline = false;
        await expectStandalone(c, before);
      });

      it("新しいセッションの最初の要求が 401 なら、マスターパスワードで解錠できる形に戻る", async () => {
        const { c, before } = await waiting((ids) => {
          const res = issued(ids);
          server.sessions.get("ext-session-issued")!.revoked = true;
          return json(200, res);
        });
        const res = await poll(c);
        expect(res).toMatchObject({ ok: false, error: APPROVAL_LOST });
        expect(res.view).toMatchObject({ status: "locked", agent: null, secretKeyStored: true });
        await expectStandalone(c, before);
        expect((await open(c)).agentSwitch).toBe("available");
      });

      it("最初の要求が通信の失敗なら前の記録を残し、起き直したあとの成功で Secret Key を消す", async () => {
        const { c, before } = await waiting((ids) => json(200, issued(ids)));
        const fetchNow = globalThis.fetch;
        let offline = true;
        vi.stubGlobal("fetch", (input: string, init?: RequestInit) => {
          if (offline && isCheckpoint("", input)) return Promise.reject(new TypeError("network"));
          return fetchNow(input, init);
        });
        await poll(c);
        expect(stored().account.unconfirmed?.previous).toEqual(before);
        expect(revoked(before.sessionId!)).toBe(false);
        offline = false;
        const again = new Controller(platform);
        await again.start();
        await vi.waitFor(() => expect(stored().account.unconfirmed).toBeUndefined());
        expect(stored().account.agent).toBe(true);
        expect(secretInDisk()).toBe(false);
        await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
      });

      it("待っているあいだに service worker が起き直しても待ちを続け、ブラウザを閉じたら今の形に戻る", async () => {
        let approved = false;
        const { before } = await waiting((ids) => (approved ? json(200, issued(ids)) : null));
        const c = new Controller(platform);
        await c.start();
        expect(c.view()).toMatchObject({ status: "unlocked", agentSwitch: "pending", agentPasskeyPending: { userCode: "ABCD-EFGH" } });
        // ポップアップを開かなくても、定期の確認で受け取る
        approved = true;
        await c.onAlarm();
        expect(stored().account).toMatchObject({ agent: true, secretKey: null, sessionId: "ext-session-issued" });
        await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
        await call(c, { type: "logout" });

        const second = await waiting();
        platform.session.closeBrowser();
        const reopened = new Controller(platform);
        expect((await open(reopened)).agentSwitch).toBe("available");
        await expectStandalone(reopened, second.before);
      });

      it("待っているあいだもロックとマスターパスワードでの解錠ができ、確認コードを替えない", async () => {
        const { c, api, before } = await waiting();
        await expectStandalone(c, before);
        expect(c.view().agentSwitch).toBe("pending");
        // ほかのポップアップから始めても、出してある確認コードを使えなくしない
        await call(c, { type: "agentSwitchStart" });
        expect(scopeCalls(api)).toHaveLength(1);
        // 自動の問い合わせは、ロックの期限を延ばさない
        const active = platform.session.read(SESSION_LAST_ACTIVE);
        platform.clock.now += 60_000;
        await poll(c);
        expect(platform.session.read(SESSION_LAST_ACTIVE)).toBe(active);
      });

      it("待っているあいだに、求めた Vault がポリシーから外れたら、要求を取り消して今の形のまま使う", async () => {
        const { c, agent, api, before } = await waiting();
        agent.set({ extensionVaults: [loginVault().id], policyVersion: 2 });
        await vi.waitFor(() => expect(c.view().agentSwitch).toBe("available"));
        expect(api.calls.some((r) => r.path.endsWith("/cancel"))).toBe(true);
        expect(c.view()).toMatchObject({ status: "unlocked", notices: [AGENT_POLICY_CHANGED] });
        await expectStandalone(c, before);
      });

      it("セッションが失効していたら、承認での新しいログインを始め、済むまで Secret Key を残す", async () => {
        for (const outcome of ["issued", "rejected"] as const) {
          const { c, before, api } = await standalone([loginVault().id]);
          await open(c);
          server.sessions.get(before.sessionId!)!.revoked = true;
          api.respond((path, body) => {
            if (path.endsWith("/scope-change")) return json(401, { error: "unauthorized" });
            if (path.endsWith("/start")) {
              expect(body).toMatchObject({ email: EMAIL, extension_id: "test-extension", vault_ids: [loginVault().id] });
              return json(200, STARTED);
            }
            if (!path.endsWith("/poll")) return null;
            const res = issued([loginVault().id], outcome);
            if (outcome === "rejected") server.sessions.get("ext-session-rejected")!.revoked = true;
            return json(200, res);
          });
          const res = await call(c, { type: "agentSwitchStart" });
          expect(res.ok).toBe(true);
          expect(res.view).toMatchObject({ status: "needsLogin", secretKeyStored: true, agentPasskeyPending: { userCode: "ABCD-EFGH" } });
          expect(res.view.agentPasskeyPending?.scopeChange).toBeUndefined();
          expect(stored().account).toMatchObject({ refreshToken: null, secretKey: before.secretKey });
          expect(stored().account.agent).toBeUndefined();
          await poll(c);
          if (outcome === "issued") {
            expect(c.view()).toMatchObject({ status: "locked", agent: "connected" });
            expect(secretInDisk()).toBe(false);
            expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
          } else {
            // 使えないセッションだった：Secret Key を入れ直さなくても、マスターパスワードでログインし直せる
            expect(c.view()).toMatchObject({ status: "needsLogin", agent: null, secretKeyStored: true });
            platform.connectNative = undefined;
            c["link"] = null;
            const login = await call(c, loginRequest({ secretKey: null, reselect: false }));
            expect(login.view).toMatchObject({ status: "unlocked", agent: null });
          }
          await call(c, { type: "logout" });
        }
      });

      it("始める要求や、範囲が変わらないときの切り替えのあいだにログアウトしたら、アカウントを戻さない", async () => {
        const both = [loginVault().id, secretVault().id];
        for (const policy of [both, [loginVault().id]]) {
          const { c, agent, before } = await standalone(policy);
          await open(c);
          const reply = globalThis.fetch;
          let release = () => {};
          const gate = new Promise<void>((r) => (release = r));
          let asked = false;
          vi.stubGlobal("fetch", async (input: string, init?: RequestInit) => {
            const res = await reply(input, init);
            if (input.endsWith("/scope-change")) {
              asked = true;
              await gate;
            }
            return res;
          });
          const starting = call(c, { type: "agentSwitchStart" });
          await vi.waitFor(() => expect(asked).toBe(true));
          await call(c, { type: "logout" });
          release();
          expect((await starting).ok).toBe(false);
          expect(c.view().status).toBe("signedOut");
          expect(platform.local.read(LOCAL_ACCOUNT)).toBeUndefined();
          expect(platform.session.read(SESSION_AGENT_APPROVAL)).toBeUndefined();
          expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
          expect(agent.connected).toBe(false);
          await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
          vi.stubGlobal("fetch", reply);
        }
      });

      it("発行済み（409）なら待ちだけをやめ、今の形のまま使え、もう一度始められる", async () => {
        const { c, before } = await waiting(() => json(409, { error: "already_issued" }));
        const kept = snapshot();
        expect(await poll(c)).toMatchObject({ ok: false, error: APPROVAL_LOST });
        expect(c.view()).toMatchObject({ status: "unlocked", agentSwitch: "available" });
        expect(snapshot()).toEqual(kept);
        await expectStandalone(c, before);
        expect((await call(c, { type: "agentSwitchStart" })).view.agentSwitch).toBe("pending");
      });

      it("待っているあいだに自動ロックしても、待ちを続け、承認されたら切り替わる", async () => {
        let approved = false;
        const { c, before } = await waiting((ids) => (approved ? json(200, issued(ids)) : null));
        platform.clock.now += 15 * 60_000;
        await c.onAlarm();
        expect(c.view()).toMatchObject({ status: "locked", notices: [LOCKED_IDLE], agentSwitch: "pending" });
        expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
        await expectStandalone(c, before);
        approved = true;
        await c.onAlarm();
        expect(stored().account).toMatchObject({ agent: true, secretKey: null, sessionId: "ext-session-issued" });
      });

      it("「範囲は変わらない」で、鍵を消してから保存する前に止まったら、起き直して今の形で解錠できる", async () => {
        const { c, before } = await standalone([loginVault().id]);
        await open(c);
        let writing = false;
        platform.local.beforeSet = (key) => {
          if (key !== LOCAL_ACCOUNT) return Promise.resolve();
          writing = true;
          return new Promise(() => undefined);
        };
        void call(c, { type: "agentSwitchStart" });
        await vi.waitFor(() => expect(writing).toBe(true));
        expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
        platform.local.beforeSet = null;
        const again = new Controller(platform);
        await again.start();
        expect(again.view()).toMatchObject({ status: "locked", agent: null, secretKeyStored: true });
        await expectStandalone(again, before);
      });

      it("リフレッシュのあとの送り直しも 401 なら、トークンを戻し、解錠中のセッションを使い続ける", async () => {
        const { c, api } = await standalone([secretVault().id]);
        await open(c);
        api.respond(() => json(401, { error: "unauthorized" }));
        const refreshes = () => server.requests.filter((r) => isRefresh(r.method, r.path)).length;
        const before = refreshes();
        expect((await call(c, { type: "agentSwitchStart" })).ok).toBe(false);
        // リフレッシュは通り、同じ操作の中では取り替え直さない
        expect(refreshes()).toBe(before + 1);
        const res = await call(c, { type: "sync" });
        expect(res.ok).toBe(true);
        expect(res.view.status).toBe("unlocked");
      });

      it("要求を送っているあいだに Vault がポリシーから外れたら、始めずに知らせ、サーバの要求を取り消す", async () => {
        const both = [loginVault().id, secretVault().id];
        for (const [from, to] of [[both, [loginVault().id]], [both, []], [[loginVault().id], []]] as [string[], string[]][]) {
          const { c, agent, before, api } = await standalone(from);
          await open(c);
          const kept = snapshot();
          const reply = globalThis.fetch;
          vi.stubGlobal("fetch", async (input: string, init?: RequestInit) => {
            const res = await reply(input, init);
            if (input.endsWith("/scope-change")) {
              agent.set({ extensionVaults: to, policyVersion: 2 });
              await flush();
            }
            return res;
          });
          expect(await call(c, { type: "agentSwitchStart" })).toMatchObject({ ok: false, error: AGENT_POLICY_CHANGED });
          vi.stubGlobal("fetch", reply);
          await flush();
          expect(c.view().agentPasskeyPending).toBeUndefined();
          expect(c.view().status).toBe("unlocked");
          expect(snapshot()).toEqual(kept);
          expect(api.calls.some((r) => r.path.endsWith("/cancel"))).toBe(from.length === 2);
          expect(agent.connected).toBe(to.length > 0);
          await expectStandalone(c, before);
          await call(c, { type: "logout" });
        }
      });

      it("外れた Vault が、取り消す前にポリシーへ戻ったら、待ちを続ける。一覧が空になったら取り消してつなぎを閉じる", async () => {
        const { c, agent, api } = await waiting();
        const both = [...agent.state.extensionVaults];
        // キューをふさいで、取り消しの前に一覧を戻す
        server.requests.length = 0;
        const release = server.hold((_, path) => path.endsWith("/sync"));
        const syncing = call(c, { type: "sync" });
        await vi.waitFor(() => expect(server.requests.some((r) => r.path.includes("/sync"))).toBe(true));
        agent.set({ extensionVaults: [loginVault().id], policyVersion: 2 });
        await flush();
        agent.set({ extensionVaults: both, policyVersion: 3 });
        await flush();
        release();
        await syncing;
        await flush();
        expect(c.view()).toMatchObject({ agentSwitch: "pending", notices: [] });
        expect(api.calls.some((r) => r.path.endsWith("/cancel"))).toBe(false);
        agent.set({ extensionVaults: [], policyVersion: 4 });
        await vi.waitFor(() => expect(c.view().agentSwitch).toBeUndefined());
        await flush();
        expect(api.calls.some((r) => r.path.endsWith("/cancel"))).toBe(true);
        expect(agent.connected).toBe(false);
      });

      it("形 3 に対応しない常駐サービスなら、公開鍵ラップの Vault が無くても、始めずに更新を案内する", async () => {
        // 今の範囲と重なる Vault が無いときは、鍵を試さない。それでも始めない
        for (const policy of [[loginVault().id], [secretVault().id]]) {
          for (const formats of [null, [2], [1, 2]]) {
            const { c, agent, api, before } = await standalone(policy);
            agent.transferFormats = formats;
            agent.set({});
            await open(c);
            const res = await call(c, { type: "agentSwitchStart" });
            expect(res).toMatchObject({ ok: false, error: AGENT_UPDATE_REQUIRED });
            expect(res.view).toMatchObject({ status: "unlocked", agent: null });
            expect(agent.received.filter((m) => m.type === "unlock")).toEqual([]);
            expect(scopeCalls(api)).toEqual([]);
            expect(stored().account.secretKey).toEqual(before.secretKey);
            await call(c, { type: "logout" });
          }
        }
      });

      it("失効していて新しいログインに移る途中でログアウトしたら、承認の待ちを残さず、サーバの要求を取り消す", async () => {
        const { c, agent, before, api } = await standalone([loginVault().id]);
        await open(c);
        server.sessions.get(before.sessionId!)!.revoked = true;
        let release = () => {};
        const gate = new Promise<void>((r) => (release = r));
        api.respond((path) => {
          if (path.endsWith("/scope-change")) return json(401, { error: "unauthorized" });
          if (path.endsWith("/start")) return json(200, STARTED);
          return new Response(null, { status: 204 });
        });
        const reply = globalThis.fetch;
        let asked = false;
        vi.stubGlobal("fetch", async (input: string, init?: RequestInit) => {
          const res = await reply(input, init);
          if (input.endsWith("/extension-approvals/start")) {
            asked = true;
            await gate;
          }
          return res;
        });
        const starting = call(c, { type: "agentSwitchStart" });
        await vi.waitFor(() => expect(asked).toBe(true));
        await call(c, { type: "logout" });
        release();
        expect((await starting).ok).toBe(false);
        await flush();
        expect(c.view().agentPasskeyPending).toBeUndefined();
        expect(platform.session.read(SESSION_AGENT_APPROVAL)).toBeUndefined();
        expect(api.calls.some((r) => r.path.endsWith("/cancel"))).toBe(true);
        expect(agent.connected).toBe(false);
      });

      it("account_id を控えていない古い記録も、同じサーバとメールアドレスなら、新しいセッションが確定するまで残す", async () => {
        for (const [email, kept] of [[EMAIL, true], ["other@example.com", false]] as const) {
          const { c, before } = await standalone([loginVault().id]);
          const old: Record<string, unknown> = { ...before, email, refreshToken: null };
          delete old.accountId;
          await platform.local.set({ [LOCAL_ACCOUNT]: old });
          const again = new Controller(platform);
          await again.start();
          expect(again.view().status).toBe("needsLogin");
          await approve(again, () => {
            const res = issued([loginVault().id]);
            server.sessions.get("ext-session-issued")!.revoked = true;
            return res;
          });
          expect(again.view()).toMatchObject({ status: "needsLogin", secretKeyStored: kept });
          expect(secretInDisk()).toBe(kept);
          if (kept) expect(stored().account).toMatchObject({ email, secretKey: before.secretKey });
          await call(c, { type: "logout" });
          await call(again, { type: "logout" });
        }
      });

      describe("Secret Key を消す前に、Windows Hello で鍵を受け取れるかを試す", () => {
        const start = (c: Controller) => call(c, { type: "agentSwitchStart" });
        const prompts = (agent: FakeAgent) => agent.received.filter((m) => m.type === "unlock");
        const vaultKeysOf = (ids: string[]) => new Map(ids.map((id) => [id, new Map([[1, seeded.vaultKeys[id]!]])]));

        /** 両方の Vault を選んで拡張だけで解錠し、両方をポリシーに入れた常駐エージェントをつなぐ。 */
        async function standaloneBoth(make: (ids: string[]) => FakeAgent = agentFor): Promise<Change> {
          platform.connectNative = undefined;
          const both = [loginVault().id, secretVault().id];
          const c = new Controller(platform);
          await call(c, loginRequest());
          expect((await call(c, { type: "select", vaultIds: both })).view.status).toBe("unlocked");
          await flush();
          const before = stored().account;
          const api = scopeChangeApi();
          const agent = make(both);
          expect((await open(c)).agentSwitch).toBe("available");
          return { c, agent, before, api };
        }

        /** 記録も鍵も変わらず、要求も送っておらず、マスターパスワードで解錠できる。 */
        async function expectUntouched({ c, before, api }: Change, kept: ReturnType<typeof snapshot>): Promise<void> {
          expect(snapshot()).toEqual(kept);
          expect(scopeCalls(api)).toEqual([]);
          expect(c.view()).toMatchObject({ agent: null, secretKeyStored: true, agentFingerprint: null });
          expect(stored().account).toMatchObject({ sessionId: before.sessionId, secretKey: before.secretKey });
          expect(stored().account.agent).toBeUndefined();
          expect(revoked(before.sessionId!)).toBe(false);
          await call(c, { type: "lock" });
          const res = await unlock(c);
          expect(res.view).toMatchObject({ status: "unlocked", agent: null });
          expect(res.view.vaults.every((v) => v.state === "ok")).toBe(true);
        }

        it("鍵が無い・世代が古い・別の鍵・承認されない・時間切れ・切断なら、何も変えずに理由を出す", async () => {
          const cases: [string, (a: FakeAgent) => void, string, string[]][] = [
            ["none", (a) => (a.keys = new Map()), AGENT_KEY_STALE, [AGENT_KEY_STALE]],
            ["old", (a) => (a.keys = new Map([[loginVault().id, new Map([[0, seeded.vaultKeys[loginVault().id]!]])]])), AGENT_KEY_STALE, [AGENT_KEY_STALE]],
            ["wrong", (a) => (a.wrongKey = new Uint8Array(32).fill(7)), NO_VAULT, ["ロックされている Vault があります。"]],
            ["canceled", (a) => (a.deny = { code: "denied", reason: "hello_canceled" }), "承認されませんでした。", []],
            ["timeout", (a) => (a.deny = { code: "denied", reason: "timeout" }), "承認がタイムアウトしました。", []],
            ["drop", (a) => a.hold(), AGENT_UNAVAILABLE, []],
          ];
          for (const [name, prepare, error, notices] of cases) {
            const change = await standalone([loginVault().id, secretVault().id]);
            const { c, agent } = change;
            await open(c);
            const kept = snapshot();
            prepare(agent);
            const starting = start(c);
            if (name === "drop") {
              await vi.waitFor(() => expect(prompts(agent)).toHaveLength(1));
              agent.drop();
            }
            const res = await starting;
            expect(res, name).toMatchObject({ ok: false, error });
            expect(res.view.status, name).toBe("unlocked");
            for (const n of notices) expect(res.view.notices, name).toContain(n);
            if (name !== "drop") expect(res.view.agentSwitch, name).toBe("available");
            expect(prompts(agent), name).toHaveLength(1);
            // 求めるのは、今の範囲とポリシーの一覧の両方にある Vault だけ
            expect(prompts(agent)[0]!.vaults, name).toEqual([{ vault_id: loginVault().id, generation: 1, key_epoch: 1 }]);
            await expectUntouched(change, kept);
            await call(c, { type: "logout" });
          }
        });

        it("預け直してからやり直すと切り替わり、前の案内は消える", async () => {
          const { c, agent } = await standalone([loginVault().id]);
          await open(c);
          agent.keys = new Map();
          expect((await start(c)).view.notices).toContain(AGENT_KEY_STALE);
          agent.keys = vaultKeysOf([loginVault().id]);
          const res = await start(c);
          expect(res).toMatchObject({ ok: true, view: { status: "locked", agent: "connected", notices: [] } });
          expect(secretInDisk()).toBe(false);
        });

        it("一部だけ開けなければ、名前を出して選ばれるまで何も変えず、やめれば元のまま、続ければ切り替わる", async () => {
          for (const choice of ["cancel", "continue"] as const) {
            const change = await standaloneBoth();
            const { c, agent, before } = change;
            const kept = snapshot();
            agent.keys = vaultKeysOf([loginVault().id]);
            const res = await start(c);
            expect(res).toMatchObject({ ok: true, view: { status: "unlocked", agentSwitch: "confirm" } });
            expect(res.view.agentSwitchUnopened).toEqual([{ id: secretVault().id, name: "本番の API キー" }]);
            expect(res.view.notices).toContain(AGENT_KEY_STALE);
            expect(snapshot()).toEqual(kept);
            // ポップアップを開き直しても、選ぶところから続けられる
            expect((await open(c)).agentSwitch).toBe("confirm");
            if (choice === "cancel") {
              const cancelled = await call(c, { type: "scopeChangeCancel" });
              expect(cancelled.view).toMatchObject({ agentSwitch: "available", notices: [] });
              expect(cancelled.view.agentSwitchUnopened).toBeUndefined();
              await expectUntouched(change, kept);
            } else {
              const done = await call(c, { type: "agentSwitchContinue" });
              expect(done).toMatchObject({ ok: true, view: { status: "locked", agent: "connected" } });
              expect(stored().account).toMatchObject({ agent: true, sessionId: before.sessionId });
              expect(secretInDisk()).toBe(false);
            }
            // もう一度 Windows Hello を求めない
            expect(prompts(agent)).toHaveLength(1);
            await call(c, { type: "logout" });
          }
        });

        it("ロック中に試して一部だけ開けなければ、名前の代わりに ID を渡す", async () => {
          const { c, agent } = await standaloneBoth();
          await call(c, { type: "lock" });
          agent.keys = vaultKeysOf([loginVault().id]);
          const res = await start(c);
          expect(res.view).toMatchObject({ status: "locked", agentSwitch: "confirm", agentSwitchUnopened: [{ id: secretVault().id, name: null }] });
          // 解錠したら、試した結果は使わない
          expect((await unlock(c)).view.agentSwitch).toBe("available");
        });

        it("公開鍵ラップの Vault は、9-2 の照合に外れたら開けないとみなし、合えば切り替わる", async () => {
          server.keyHierarchyV2 = true;
          server.kdfTarget = server.kdf;
          await upgradeAccountToV2(EMAIL, PASSWORD, seeded.secretKey, BASE);
          await addPublicVaultWrap(server, BASE, EMAIL, PASSWORD, seeded.secretKey, loginVault().id);
          const pin = server.creatorCheckpoints.get(EMAIL)!;
          await platform.local.set({ [creatorPinPrefix(pin.account_id, pin.account_key_id)]: JSON.stringify(pin) });
          const change = await standalone([loginVault().id]);
          const { c, api } = change;
          const agent = agentForV2([loginVault().id]);
          await open(c);
          const kept = snapshot();
          for (const [tamper, notice] of [["wrappedKeySha256", VAULT_KEY_REWRAP], ["accountId", ACCOUNT_MISMATCH], ["registryDigest", CREATOR_REGISTRY_OLDER]] as const) {
            agent.tamper = tamper;
            const res = await start(c);
            expect(res, tamper).toMatchObject({ ok: false, error: NO_VAULT });
            expect(res.view.notices, tamper).toContain(notice);
            expect(snapshot()).toEqual(kept);
          }
          expect(prompts(agent).at(-1)!.v2_vault_ids).toEqual([loginVault().id]);
          expect(scopeCalls(api)).toEqual([]);
          // 確認値を読むときの 401 のあと、リフレッシュも届かなくても、ログアウトにしない
          const asked = prompts(agent).length;
          const reply = globalThis.fetch;
          vi.stubGlobal("fetch", (input: string, init?: RequestInit) => {
            if (isCheckpoint("", input)) return Promise.resolve(json(401, { error: "unauthorized" }));
            if (input.endsWith("/auth/refresh")) return Promise.reject(new TypeError("network"));
            return reply(input, init);
          });
          expect(await start(c)).toMatchObject({ ok: false, error: "サーバに接続できません。", view: { status: "unlocked" } });
          vi.stubGlobal("fetch", reply);
          expect(prompts(agent)).toHaveLength(asked);
          await expectUntouched(change, kept);
          agent.tamper = null;
          expect(await start(c)).toMatchObject({ ok: true, view: { agent: "connected" } });
          expect(secretInDisk()).toBe(false);
        });

        it("試しているあいだにロック・ログアウト・ポリシーの変化・常駐エージェントのロックがあれば、切り替えない", async () => {
          for (const event of ["lock", "device", "policy", "agentLock", "logout"] as const) {
            const change = await standalone([loginVault().id]);
            const { c, agent, before, api } = change;
            await open(c);
            const kept = snapshot();
            agent.hold();
            const starting = start(c);
            await vi.waitFor(() => expect(prompts(agent)).toHaveLength(1));
            if (event === "lock") await call(c, { type: "lock" });
            else if (event === "device") await c.onDeviceLocked();
            else if (event === "policy") agent.set({ policyVersion: 2 });
            else if (event === "agentLock") agent.deny = { code: "locked", reason: null };
            else await call(c, { type: "logout" });
            agent.release();
            const res = await starting;
            expect(res.ok, event).toBe(false);
            expect(c.view().agentFingerprint, event).toBeNull();
            expect(scopeCalls(api), event).toEqual([]);
            if (event === "logout") {
              expect(c.view().status).toBe("signedOut");
              expect(platform.local.read(LOCAL_ACCOUNT)).toBeUndefined();
              await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
            } else {
              const locked = event === "lock" || event === "device";
              expect(c.view().status, event).toBe(locked ? "locked" : "unlocked");
              if (event === "policy") expect(res).toMatchObject({ error: AGENT_POLICY_CHANGED });
              if (event === "agentLock") expect(res).toMatchObject({ error: "承認中に Windows サービスがロックされました。" });
              if (locked) expect(snapshot(), event).toEqual({ ...kept, unlock: undefined });
              await expectUntouched(change, locked ? snapshot() : kept);
            }
            await call(c, { type: "logout" });
          }
        });

        it("試しているあいだに service worker が止まっても、起き直して今の形のまま使える", async () => {
          const change = await standalone([loginVault().id]);
          const { c, agent } = change;
          await open(c);
          const kept = snapshot();
          agent.hold();
          void start(c);
          await vi.waitFor(() => expect(prompts(agent)).toHaveLength(1));
          expect(snapshot()).toEqual(kept);
          const again = new Controller(platform);
          await again.start();
          expect(again.view()).toMatchObject({ status: "unlocked", agent: null });
          await flush();
          await expectUntouched({ ...change, c: again }, kept);
        });

        it("受け取った鍵の鍵束は、開けても開けなくても、承認の要求を送る前に消す", async () => {
          const make = vi.spyOn(Keyring, "vault_only");
          try {
            for (const wrong of [false, true]) {
              const { c, agent, api } = await standalone([loginVault().id, secretVault().id]);
              await open(c);
              if (wrong) agent.wrongKey = new Uint8Array(32).fill(7);
              make.mockClear();
              const res = await start(c);
              expect(res.ok).toBe(!wrong);
              expect(scopeCalls(api)).toHaveLength(wrong ? 0 : 1);
              const made = make.mock.results.map((r) => r.value as unknown as { __wbg_ptr: number });
              expect(made).toHaveLength(1);
              expect(made[0]!.__wbg_ptr).toBe(0);
              // 今の形で解錠している鍵は残る
              expect(c.holdsVaultKey(loginVault().id)).toBe(true);
              expect(c.holdsVaultKey(secretVault().id)).toBe(false);
              await call(c, { type: "logout" });
            }
          } finally {
            make.mockRestore();
          }
        });

        it("続けるかを聞いているあいだにポリシーの変化・切断・ロックがあれば結果を捨て、続けても始めない", async () => {
          const reasons = {
            policy: AGENT_POLICY_CHANGED,
            drop: AGENT_SWITCH_DISCARDED,
            lock: "ロックされたため、取り消しました。",
          };
          for (const event of ["policy", "drop", "lock"] as const) {
            const change = await standaloneBoth();
            const { c, agent } = change;
            agent.keys = vaultKeysOf([loginVault().id]);
            expect((await start(c)).view.agentSwitch).toBe("confirm");
            if (event === "policy") agent.set({ policyVersion: 2 });
            else if (event === "drop") agent.drop();
            else await call(c, { type: "lock" });
            await flush();
            expect(c.view().agentSwitch, event).toBe(event === "drop" ? undefined : "available");
            expect(c.view().agentSwitchUnopened, event).toBeUndefined();
            const kept = snapshot();
            expect(await call(c, { type: "agentSwitchContinue" }), event).toMatchObject({ ok: false, error: reasons[event] });
            await expectUntouched(change, kept);
            expect(prompts(agent), event).toHaveLength(1);
            await call(c, { type: "logout" });
          }
        });

        it("続けると選んだあと、要求を送る前にロックされたら、ポリシーの変化ではなくロックを知らせる", async () => {
          const change = await standaloneBoth();
          const { c, agent, api } = change;
          agent.keys = vaultKeysOf([loginVault().id]);
          expect((await start(c)).view.agentSwitch).toBe("confirm");
          // 要求の準備（トークンの読み直し）のあいだにロックする
          c["api"]!.clearTokens();
          const get = platform.session.get.bind(platform.session);
          let locking: Promise<void> | null = null;
          const spy = vi.spyOn(platform.session, "get").mockImplementation(async (keys) => {
            const got = await get(keys);
            if (keys.length === 1 && keys[0] === SESSION_ACCESS_TOKEN) await (locking ??= c.lock(null));
            return got;
          });
          const res = await call(c, { type: "agentSwitchContinue" });
          spy.mockRestore();
          expect(locking).not.toBeNull();
          expect(res).toMatchObject({ ok: false, error: "ロックされたため、取り消しました。" });
          expect(scopeCalls(api)).toEqual([]);
          await expectUntouched(change, snapshot());
        });

        it("サーバに無い（404）Vault は試す対象から外し、残りが無ければ Windows Hello を求めずに要求を作る", async () => {
          for (const missing of [[secretVault().id], [loginVault().id, secretVault().id]]) {
            const { c, agent, api } = await standaloneBoth();
            // 同じ ID で作り直されていて、今のセッションでは 404 になる
            const reply = globalThis.fetch;
            vi.stubGlobal("fetch", (input: string, init?: RequestInit) =>
              missing.some((id) => input.endsWith(`/vaults/${id}`)) ? Promise.resolve(json(404, { error: "not_found" })) : reply(input, init),
            );
            const res = await start(c);
            vi.stubGlobal("fetch", reply);
            expect(res).toMatchObject({ ok: true, view: { agent: "connected" } });
            expect(prompts(agent).map((m) => (m.vaults as { vault_id: string }[]).map((v) => v.vault_id))).toEqual(
              missing.length === 1 ? [[loginVault().id]] : [],
            );
            expect(scopeCalls(api)).toHaveLength(1);
            await call(c, { type: "logout" });
          }
        });

        it("試しているあいだは指紋を出し、ほかのポップアップから始めても承認の画面を重ねない", async () => {
          const { c, agent } = await standalone([loginVault().id]);
          await open(c);
          expect(prompts(agent)).toHaveLength(0);
          agent.hold();
          const starting = start(c);
          await vi.waitFor(() => expect(prompts(agent)).toHaveLength(1));
          expect(c.view()).toMatchObject({ status: "unlocked", agentSwitch: "trying", agentFingerprint: expect.any(String) });
          await start(c);
          agent.release();
          expect((await starting).view.agent).toBe("connected");
          expect(prompts(agent)).toHaveLength(1);
        });

        it("両方にある Vault が無ければ、Windows Hello を求めずに要求を作る", async () => {
          const { c, agent, api } = await standalone([secretVault().id]);
          await open(c);
          expect((await start(c)).view.agentSwitch).toBe("pending");
          expect(prompts(agent)).toHaveLength(0);
          expect(scopeCalls(api)).toHaveLength(1);
        });

        it("行を読むときの通信の失敗では、アクセストークンが切れていても、セッションも鍵も残す", async () => {
          const change = await standalone([loginVault().id]);
          const { c, agent } = change;
          await open(c);
          const kept = snapshot();
          const reply = globalThis.fetch;
          vi.stubGlobal("fetch", (input: string, init?: RequestInit) => {
            if (input.endsWith(`/vaults/${loginVault().id}`)) return Promise.resolve(json(401, { error: "unauthorized" }));
            if (input.endsWith("/auth/refresh")) return Promise.reject(new TypeError("network"));
            return reply(input, init);
          });
          expect(await start(c)).toMatchObject({ ok: false, error: "サーバに接続できません。", view: { status: "unlocked" } });
          vi.stubGlobal("fetch", reply);
          expect(prompts(agent)).toHaveLength(0);
          await expectUntouched(change, kept);
        });
      });

      it("確定する前にポリシーから範囲の Vault がすべて外れ、変更を取りやめたら、ログアウトせずに拡張だけの形へ戻る", async () => {
        for (const policy of [[], ["vault-of-another-account"]]) {
          const { c, agent, before } = await waiting((ids) => json(200, issued(ids)));
          const reply = globalThis.fetch;
          vi.stubGlobal("fetch", (input: string, init?: RequestInit) =>
            isCheckpoint("", input) ? Promise.reject(new TypeError("network")) : reply(input, init),
          );
          await poll(c);
          vi.stubGlobal("fetch", reply);
          expect(stored().account).toMatchObject({ agent: true, unconfirmed: { previous: before } });
          agent.set({ extensionVaults: policy, policyVersion: 2 });
          await flush();
          expect(c.view().scopeChange).toMatchObject({ state: "needed", signsOut: false });
          server.requests.length = 0;
          const res = await call(c, { type: "scopeChangeCancel" });
          expect(res.view).toMatchObject({ status: "locked", agent: null, secretKeyStored: true, notices: [AGENT_POLICY_CHANGED] });
          expect(stored().account).toEqual(before);
          await flush();
          // 新しいセッションに失効を送ると、サーバが最初の要求とみなして前のセッションを失効させる
          expect(server.requests.some((r) => r.path.endsWith("/auth/logout"))).toBe(false);
          expect(platform.local.read(LOCAL_REVOCATIONS) ?? []).toEqual([]);
          await expectStandalone(c, before);
          await call(c, { type: "logout" });
        }
      });

      /** 新しいセッションの最初の要求が届かないようにして、`run` を行う。 */
      async function withoutCheckpoint(run: () => Promise<unknown>): Promise<void> {
        const reply = globalThis.fetch;
        vi.stubGlobal("fetch", (input: string, init?: RequestInit) =>
          isCheckpoint("", input) ? Promise.reject(new TypeError("network")) : reply(input, init),
        );
        await run();
        vi.stubGlobal("fetch", reply);
      }

      it("控えの前のセッションが失効済みなら、取りやめでログアウトになると示し、Secret Key を残してログインし直せる", async () => {
        const { c, agent, before, api } = await standalone([loginVault().id]);
        await open(c);
        server.sessions.get(before.sessionId!)!.revoked = true;
        api.respond((path) => {
          if (path.endsWith("/scope-change")) return json(401, { error: "unauthorized" });
          if (path.endsWith("/start")) return json(200, STARTED);
          return json(200, issued([loginVault().id]));
        });
        await call(c, { type: "agentSwitchStart" });
        await withoutCheckpoint(() => poll(c));
        expect(stored().account).toMatchObject({ agent: true, unconfirmed: { previous: { refreshToken: null, secretKey: before.secretKey } } });
        agent.set({ extensionVaults: [], policyVersion: 2 });
        await flush();
        expect(c.view().scopeChange).toMatchObject({ state: "needed", signsOut: true });
        const res = await call(c, { type: "scopeChangeCancel" });
        expect(res.view).toMatchObject({ status: "needsLogin", agent: null, secretKeyStored: true, notices: [SCOPE_CHANGE_SIGNED_OUT] });
        // 承認でのログインで発行されたセッションは、置き換える相手が無いので失効させる
        await vi.waitFor(() => expect(revoked("ext-session-issued")).toBe(true));
        const login = await call(c, loginRequest({ secretKey: null, reselect: false }));
        expect(login.view).toMatchObject({ status: "unlocked", agent: null });
      });

      it("控えが 2 段でも拡張だけの形へ戻り、承認でのログインのセッションだけに失効を送る", async () => {
        const { c, agent, before } = await waiting((ids) => json(200, issued(ids, "changed")));
        await withoutCheckpoint(async () => {
          await poll(c);
          await approve(c, () => issued([loginVault().id], "login"));
        });
        expect(stored().account).toMatchObject({
          sessionId: "ext-session-login",
          unconfirmed: { previous: { sessionId: "ext-session-changed", unconfirmed: { scopeChange: true, previous: before } } },
        });
        agent.set({ extensionVaults: [], policyVersion: 2 });
        await flush();
        expect(c.view().scopeChange).toMatchObject({ signsOut: false });
        await call(c, { type: "scopeChangeCancel" });
        expect(stored().account).toEqual(before);
        await vi.waitFor(() => expect(revoked("ext-session-login")).toBe(true));
        await flush();
        expect(revoked("ext-session-changed")).toBe(false);
        expect(platform.local.read(LOCAL_REVOCATIONS) ?? []).toEqual([]);
        await expectStandalone(c, before);
      });

      it("待っているあいだに Vault を選び直したら、前の要求の待ちを使わない", async () => {
        const { c, agent } = await waiting((ids) => json(200, issued(ids)));
        // 選び直しのログインでは、常駐エージェントにつながらなかった
        agent.unavailable = true;
        agent.drop();
        await call(c, loginRequest());
        const res = await call(c, { type: "select", vaultIds: [secretVault().id] });
        expect(res.view.status).toBe("unlocked");
        const { sessionId } = stored().account;
        await c.onAlarm();
        expect((await poll(c)).ok).toBe(false);
        expect(stored().account).toMatchObject({ sessionId, vaultIds: [secretVault().id] });
        expect(stored().account.agent).toBeUndefined();
      });
    });

    it("Account Key の ID の控えは、承認で記録を作り直しても残る", async () => {
      const { before } = await signedInAgent();
      const ids = { accountKeyId: "current", pendingAccountKeyId: null, retiredAccountKeyIds: ["old"] };
      await platform.local.set({ [LOCAL_ACCOUNT]: { ...before, ...ids } });
      const c = new Controller(platform);
      await c.start();
      await approve(c, () => issued([loginVault().id]));
      expect(stored().account.accountKeyId).toBeUndefined();
      expect(platform.local.read(`accountKeys:${BASE}|${before.accountId}`)).toEqual(ids);
    });

    it("最初の要求が通信の失敗なら両方を残し、次に送り直して成功したら旧セッションを失効させる", async () => {
      const { c, before } = await signedInAgent();
      server.failNext(isCheckpoint, "network");
      const res = await approve(c, () => issued([loginVault().id]));
      expect(res.ok && res.agentPasskeyPollStatus).toBe("issued");
      expect(stored().account.sessionId).toBe("ext-session-issued");
      expect(stored().account.unconfirmed?.previous?.sessionId).toBe(before.sessionId);
      expect(revoked(before.sessionId!)).toBe(false);
      expect((await call(c, { type: "getState" })).view.status).toBe("locked");
      await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
      expect(stored().account.unconfirmed).toBeUndefined();
      expect(stored().account.sessionId).toBe("ext-session-issued");
    });

    it("解錠のときも、最初の要求を先に送り直す", async () => {
      const { c, before } = await signedInAgent();
      server.failNext(isCheckpoint, "server");
      await approve(c, () => issued([loginVault().id]));
      expect(revoked(before.sessionId!)).toBe(false);
      expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
      await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
      expect(stored().account.unconfirmed).toBeUndefined();
    });

    it("最初の要求が 401 なら旧セッションに戻る", async () => {
      const { c, before } = await signedInAgent();
      const res = await approve(c, () => {
        const result = issued([loginVault().id]);
        server.sessions.get(result.session_id)!.revoked = true;
        return result;
      });
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.error).toBe(SESSION_EXPIRED);
      expect(stored().account).toEqual(before);
      expect(revoked(before.sessionId!)).toBe(false);
      // 旧セッションのまま解錠できる
      expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
    });

    it("アクセストークンが切れていて、リフレッシュが通信の失敗だったときは、旧セッションに戻さない", async () => {
      const { c, before } = await signedInAgent();
      server.failNext(isRefresh, "network");
      await approve(c, () => {
        const result = issued([loginVault().id]);
        server.access.delete(result.access_token);
        return result;
      });
      expect(stored().account.sessionId).toBe("ext-session-issued");
      expect(stored().account.refreshToken).toBe("refresh-issued");
      expect(stored().account.unconfirmed?.previous?.sessionId).toBe(before.sessionId);
      await call(c, { type: "getState" });
      await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
      expect(stored().account.sessionId).toBe("ext-session-issued");
      expect(stored().account.unconfirmed).toBeUndefined();
    });

    it("保存の直後に service worker が止まって起き直しても、続きから進む", async () => {
      for (const alive of [true, false]) {
        const { c, before } = await signedInAgent();
        const name = alive ? "alive" : "dead";
        server.failNext(isCheckpoint, "network");
        await approve(c, () => issued([loginVault().id], name));
        expect(stored().account.unconfirmed?.previous?.sessionId).toBe(before.sessionId);
        if (!alive) server.sessions.get(`ext-session-${name}`)!.revoked = true;
        // ブラウザを閉じて起き直す（アクセストークンも消える）
        platform.session.closeBrowser();
        const c2 = new Controller(platform);
        await c2.start();
        await vi.waitFor(() => expect(stored().account.unconfirmed).toBeUndefined());
        await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(alive));
        expect(stored().account.sessionId).toBe(alive ? `ext-session-${name}` : before.sessionId);
        expect((await call(c2, { type: "getState" })).view.status).toBe("locked");
      }
    });

    it("旧セッションが別のアカウントのものなら、401 でも戻さずに失効させる", async () => {
      for (const alive of [true, false]) {
        const { c, before } = await signedInAgent();
        // 置いてある記録を、同じサーバの別のアカウントのものに変える
        await platform.local.set({ [LOCAL_ACCOUNT]: { ...before, email: "other@example.com", accountId: "acct-other" } });
        const c2 = new Controller(platform);
        await c2.start();
        const res = await approve(c2, () => {
          const result = issued([loginVault().id], alive ? "alive" : "dead");
          if (!alive) server.sessions.get(result.session_id)!.revoked = true;
          return result;
        });
        expect(res.ok).toBe(alive);
        await vi.waitFor(() => expect(revoked(before.sessionId!)).toBe(true));
        expect(res.view.status).toBe(alive ? "locked" : "needsLogin");
        expect(stored().account.email).toBe(EMAIL);
        expect(stored().account.unconfirmed).toBeUndefined();
        await call(c, { type: "logout" });
      }
    });

    it("ログアウトと別のログインでは、控えのセッションも失効させて消す", async () => {
      for (const next of ["logout", "login"] as const) {
        const { c, before } = await signedInAgent();
        server.failNext(isCheckpoint, "network");
        await approve(c, () => issued([loginVault().id], next));
        expect(revoked(before.sessionId!)).toBe(false);
        if (next === "logout") await call(c, { type: "logout" });
        else await agentLogin(c);
        await vi.waitFor(() => {
          expect(revoked(before.sessionId!)).toBe(true);
          expect(revoked(`ext-session-${next}`)).toBe(true);
        });
        if (next === "logout") expect(platform.local.read(LOCAL_ACCOUNT)).toBeUndefined();
        else expect(stored().account.unconfirmed).toBeUndefined();
      }
    });

    it("別のログインでは、控えのセッションの失効を、新しい記録の保存より先に記録する", async () => {
      const { c } = await signedInAgent();
      server.failNext(isCheckpoint, "network");
      await approve(c, () => issued([loginVault().id], "held"));
      expect(stored().account.unconfirmed).toBeDefined();
      // 前の流れの書き込みを終わらせてから、ログインの書き込みだけを見る。
      await new Promise((r) => setTimeout(r, 0));
      platform.local.log.length = 0;
      await agentLogin(c);
      const revocation = platform.local.log.indexOf(`set:${LOCAL_REVOCATIONS}`);
      const saved = platform.local.log.indexOf(`set:${LOCAL_ACCOUNT}`);
      expect(revocation).toBeGreaterThanOrEqual(0);
      expect(saved).toBeGreaterThanOrEqual(0);
      // 控えの失効を記録してから新しい記録を保存する（あいだで止まっても控えを失わない）。
      expect(revocation).toBeLessThan(saved);
    });

    it("控えの失効を記録しているあいだにログアウトしたら、ログインした状態に戻さず、発行されたセッションも失効させる", async () => {
      for (const agent of [true, false]) {
        const { c } = await signedInAgent();
        server.failNext(isCheckpoint, "network");
        await approve(c, () => issued([loginVault().id], `held-${agent}`));
        expect(stored().account.unconfirmed).toBeDefined();
        await flush();
        const known = new Set(server.sessions.keys());
        // 拡張だけで解錠する形（選ぶ画面で確定する）と、つなぐ形の両方で確かめる
        if (!agent) platform.connectNative = undefined;
        const c2 = agent ? c : new Controller(platform);
        if (!agent) {
          server.failNext(isCheckpoint, "network");
          expect((await call(c2, loginRequest())).view.status).toBe("selecting");
        }
        let release: () => void = () => undefined;
        const gate = new Promise<void>((r) => (release = r));
        let waiting = false;
        platform.local.beforeSet = async (key) => {
          if (key !== LOCAL_REVOCATIONS) return;
          waiting = true;
          await gate;
        };
        const login = call(c2, agent ? loginRequest({ reselect: false }) : { type: "select", vaultIds: [loginVault().id] });
        await vi.waitFor(() => expect(waiting).toBe(true));
        const logout = call(c2, { type: "logout" });
        await flush();
        platform.local.beforeSet = null;
        release();
        await Promise.all([login, logout]);
        await flush();
        expect(c2.view().status).toBe("signedOut");
        expect(platform.local.read(LOCAL_ACCOUNT)).toBeUndefined();
        await vi.waitFor(() => {
          for (const [id, s] of server.sessions) if (!known.has(id)) expect(s.revoked, id).toBe(true);
        });
      }
    });

    it("控えの失効を記録しているあいだにロックしたら、鍵を戻さずにロックのままにする", async () => {
      const { c } = await signedInAgent();
      server.failNext(isCheckpoint, "network");
      await approve(c, () => issued([loginVault().id], "held"));
      await flush();
      platform.connectNative = undefined;
      const c2 = new Controller(platform);
      server.failNext(isCheckpoint, "network");
      expect((await call(c2, loginRequest())).view.status).toBe("selecting");
      let release: () => void = () => undefined;
      const gate = new Promise<void>((r) => (release = r));
      let waiting = false;
      platform.local.beforeSet = async (key) => {
        if (key !== LOCAL_REVOCATIONS) return;
        waiting = true;
        await gate;
      };
      const select = call(c2, { type: "select", vaultIds: [loginVault().id] });
      await vi.waitFor(() => expect(waiting).toBe(true));
      await c2.lock(null);
      platform.local.beforeSet = null;
      release();
      await select;
      expect(c2.view().status).toBe("locked");
      expect(c2.holdsVaultKey(loginVault().id)).toBe(false);
      expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
      expect(stored().account.unconfirmed).toBeUndefined();
    });

    it("確定しない承認が続いても、控えを読める深さに収め、外した段のセッションを失効させる", async () => {
      const { c, before } = await signedInAgent();
      const count = MAX_HELD_DEPTH + 2;
      for (let i = 0; i < count; i += 1) {
        server.failNext(isCheckpoint, "network");
        await approve(c, () => issued([loginVault().id], `n${i}`));
      }
      const { account } = stored();
      expect(account).not.toBeNull();
      expect(account.sessionId).toBe(`ext-session-n${count - 1}`);
      const held = heldAccounts(account).map((a) => a.sessionId);
      expect(held).toHaveLength(MAX_HELD_DEPTH);
      // 確定している最初のセッションは、戻り先として残す
      expect(held.at(-1)).toBe(before.sessionId);
      expect(revoked(before.sessionId!)).toBe(false);
      const dropped = Array.from({ length: count - 1 }, (_, i) => `ext-session-n${i}`).filter((id) => !held.includes(id));
      expect(dropped).toHaveLength(2);
      await vi.waitFor(() => expect(dropped.every(revoked)).toBe(true));
    });

    it("2 つ目のメールアドレスの確認で止まったら、前の確認の印を持ち越さない", async () => {
      const { c } = await signedInAgent();
      const accountId = server.user(EMAIL).accountId!;
      // このメールアドレスは別のアカウントの印になっている（発行されたアカウントとは違う）。
      await platform.local.set({
        [`accounts:${BASE}`]: JSON.stringify({ v: 1, ids: [accountId], pairs: { [EMAIL]: "acct-other" } }),
      });
      // 1 つ目の確認（入力したメールアドレス）は通り、2 つ目（サーバの今の値）で止まる。
      const res = await approve(c, () => issued([loginVault().id]), "other@example.com");
      expect(res.ok && res.agentPasskeyPollStatus).toBe("issued");
      expect(res.view.accountChanged).toEqual({ email: EMAIL, previousId: "acct-other" });
      // 止まったログインの印で、次の同期が確かめていない組を記録しない。
      expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
      const markers = JSON.parse(String(platform.local.read(`accounts:${BASE}`)));
      expect(markers.pairs[EMAIL]).toBe("acct-other");
    });

    it("確定しないまま次の承認が済んだら、成功のあとに前の 2 つのセッションを失効させる", async () => {
      const { c, before } = await signedInAgent();
      server.failNext(isCheckpoint, "network");
      await approve(c, () => issued([loginVault().id], "first"));
      server.failNext(isCheckpoint, "network");
      await approve(c, () => issued([loginVault().id], "second"));
      expect(revoked(before.sessionId!)).toBe(false);
      expect(revoked("ext-session-first")).toBe(false);
      await call(c, { type: "getState" });
      await vi.waitFor(() => {
        expect(revoked(before.sessionId!)).toBe(true);
        expect(revoked("ext-session-first")).toBe(true);
      });
      expect(stored().account.sessionId).toBe("ext-session-second");
      expect(stored().account.unconfirmed).toBeUndefined();
    });

    it("アカウントが違えば確認を出し、発行されたセッションを失効させて、前のアカウントを変えない", async () => {
      const { c } = await signedInAgent();
      // 初回の同期でアカウントの印を残す
      expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
      const before = stored().account;
      const res = await approve(c, () => ({ ...issued([loginVault().id]), account_id: "acct-recreated" }));
      // ポップアップが問い合わせをやめて表示を替えるよう、待ちが終わったことも返す
      expect(res.ok && res.agentPasskeyPollStatus).toBe("issued");
      expect(res.view.accountChanged).toEqual({ email: EMAIL, previousId: before.accountId });
      expect(res.view.status).toBe("unlocked");
      expect(res.view.agentPasskeyPending).toBeUndefined();
      expect(stored().account).toEqual(before);
      await vi.waitFor(() => expect(revoked("ext-session-issued")).toBe(true));
      expect(revoked(before.sessionId!)).toBe(false);
    });

    it("承認でのログインでも、最初の同期のあとにアカウントの印を残す", async () => {
      agentFor([loginVault().id]);
      const c = new Controller(platform);
      await approve(c, () => issued([loginVault().id]));
      expect(platform.local.read(`accounts:${BASE}`)).toBeUndefined();
      expect((await call(c, { type: "unlockAgent" })).view.status).toBe("unlocked");
      expect(String(platform.local.read(`accounts:${BASE}`))).toContain(server.user(EMAIL).accountId);
    });

    it("要求した範囲の外の Vault の ID が返ったら、発行されたセッションを失効させて止める", async () => {
      const { c, before } = await signedInAgent();
      const res = await approve(c, () => issued([loginVault().id, secretVault().id]));
      expect(res.ok).toBe(false);
      expect(res.view.status).toBe("locked");
      expect(stored().account).toEqual(before);
      await vi.waitFor(() => expect(revoked("ext-session-issued")).toBe(true));
      expect(revoked(before.sessionId!)).toBe(false);
    });

    it("マスターパスワードでログインしたつなぐ形でも、セッションの確認で master-kdf を呼ばない", async () => {
      const { c, before } = await signedInAgent();
      expect(before.kdf).not.toBeNull();
      server.requests.length = 0;
      await call(c, { type: "getState" });
      const paths = server.requests.map((r) => r.path);
      expect(paths).toContain("/api/v1/account/creator-keys/checkpoint");
      expect(paths).not.toContain("/api/v1/account/master-kdf");
    });
  });
});

describe("2 段階認証（ADR 0015 の 3-2）", () => {
  let opened: string[];

  beforeEach(() => {
    server.recoveryCodes.set(EMAIL, new Set(["AAAA-BBBB-CCCC-DDDD"]));
    server.publicUrl = "http://localhost:8080";
    opened = [];
    platform.openTab = async (url) => {
      opened.push(url);
    };
  });

  async function startLogin(c: Controller): Promise<Response> {
    const res = await call(c, loginRequest());
    expect(res.ok).toBe(true);
    expect(res.view.status).toBe("approving");
    return res;
  }

  /** 問い合わせの間隔だけ時計を進め、問い合わせの処理を終わらせる。 */
  async function advance(seconds: number): Promise<void> {
    await vi.advanceTimersByTimeAsync(seconds * 1000);
  }

  it("承認の画面をタブで開き、承認されたら Vault を選ぶ画面にする", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const c = new Controller(platform);
    const res = await startLogin(c);
    expect(res.view.approval).toEqual({
      userCode: "ABCD-EFGH",
      canOpen: true,
      pageUrl: "http://localhost:8080/login/approve",
    });
    expect(opened).toEqual(["http://localhost:8080/login/approve#code=ABCD-EFGH"]);
    // 承認されるまでは待つ。
    await advance(3);
    expect(c.view().status).toBe("approving");
    server.approvePendingLogins();
    await advance(3);
    await vi.waitFor(() => expect(c.view().status).toBe("selecting"));
    const selected = await call(c, { type: "select", vaultIds: [loginVault().id] });
    expect(selected.view.status).toBe("unlocked");
    // 承認を待つ印は残さない。
    expect(await platform.session.get(["approvalSince"])).toEqual({});
  });

  it("slow_down なら間隔を 5 秒延ばす", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const c = new Controller(platform);
    await startLogin(c);
    server.slowDownNext = true;
    await advance(3);
    await vi.waitFor(() => expect(server.polls).toBe(1));
    server.approvePendingLogins();
    // 次の問い合わせは 8 秒後（3 秒＋5 秒）。3 秒では問い合わせない。
    await advance(3);
    expect(server.polls).toBe(1);
    await advance(5);
    await vi.waitFor(() => expect(server.polls).toBe(2));
    await vi.waitFor(() => expect(c.view().status).toBe("selecting"));
  });

  it("拒否されたら待つのをやめ、知らせる", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const c = new Controller(platform);
    await startLogin(c);
    server.dropPendingLogins();
    await advance(3);
    const v = c.view();
    expect(v.status).toBe("signedOut");
    expect(v.notices).toContain(APPROVAL_EXPIRED);
  });

  it("2 段階認証を終えたあとも、前の版の記録から作り直すときは確かめずに続ける（ADR 0016 の 3-3）", async () => {
    server.accountApi = true;
    await platform.local.set({ [`known:${BASE}|${EMAIL}`]: JSON.stringify({ v: 1, items: {} }) });
    const c = new Controller(platform);
    await startLogin(c);
    const right = await call(c, { type: "recoveryLogin", code: "AAAA-BBBB-CCCC-DDDD" });
    expect(right.ok).toBe(true);
    expect(right.view.accountChanged).toBeNull();
    expect(right.view.status).toBe("selecting");
  });

  it("復旧コードでもログインを終えられる", async () => {
    const c = new Controller(platform);
    await startLogin(c);
    const wrong = await call(c, { type: "recoveryLogin", code: "ZZZZ-ZZZZ-ZZZZ-ZZZZ" });
    expect(wrong).toMatchObject({ ok: false, error: "復旧コードが正しくありません。" });
    expect(wrong.view.status).toBe("approving");
    const right = await call(c, { type: "recoveryLogin", code: "AAAA-BBBB-CCCC-DDDD" });
    expect(right.ok).toBe(true);
    expect(right.view.status).toBe("selecting");
  });

  it("キャンセル・ロックで待つのをやめる", async () => {
    const c = new Controller(platform);
    await startLogin(c);
    expect((await call(c, { type: "cancelApproval" })).view.status).toBe("signedOut");
    await startLogin(c);
    await c.onDeviceLocked();
    expect(c.view().status).toBe("signedOut");
  });

  it("ほかのオリジンの承認の画面は開かない", async () => {
    server.publicUrl = "https://serk.example.com";
    const c = new Controller(platform);
    const res = await startLogin(c);
    expect(opened).toEqual([]);
    // 開けないときも、承認の画面の URL を出す（利用者が自分で開く）。
    expect(res.view.approval).toEqual({
      userCode: "ABCD-EFGH",
      canOpen: false,
      pageUrl: "https://serk.example.com/login/approve",
    });
    await call(c, { type: "cancelApproval" });
  });

  it("承認のあとの続きの途中でキャンセルしたら、その結果を使わない", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const c = new Controller(platform);
    await startLogin(c);
    server.approvePendingLogins();
    // 続きの処理（第 2 段のパラメータの読み込み）を止めておき、そのあいだにキャンセルする。
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const realFetch = globalThis.fetch;
    vi.stubGlobal("fetch", async (input: string, init?: RequestInit) => {
      if (String(input).endsWith("/account/master-kdf")) await gate;
      return realFetch(input, init);
    });
    await advance(3);
    await vi.waitFor(() => expect(server.polls).toBe(1));
    expect(c.view().status).toBe("approving");
    await call(c, { type: "cancelApproval" });
    release();
    await vi.waitFor(() => expect(c.view().status).toBe("signedOut"));
    expect(c.view().notices).toEqual([]);
  });

  it("service worker が承認を待つあいだに止まったら、起き直したときに知らせる", async () => {
    const c = new Controller(platform);
    await startLogin(c);
    const restarted = new Controller(fakePlatform(platform.local, platform.session));
    const res = await call(restarted, { type: "getState" });
    expect(res.view.status).toBe("signedOut");
    expect(res.view.notices).toContain(APPROVAL_INTERRUPTED);
    await call(c, { type: "cancelApproval" });
  });
});

describe("account_id による記録の判定（ADR 0016 の 3-3）", () => {
  beforeEach(() => {
    server.accountApi = true;
  });

  it("確認済みの基準を account_id の鍵に置き、メールアドレスの鍵の古い記録は写さずに残す", async () => {
    await platform.local.set({ [`known:${BASE}|${EMAIL}`]: JSON.stringify({ v: 1, items: { "x/y": [9, 9] } }) });
    const c = new Controller(platform);
    const first = await call(c, loginRequest());
    // 新しい版で最初のログイン：確かめずに、空の基準で始める。
    expect(first.view.status).toBe("selecting");
    await call(c, { type: "select", vaultIds: [loginVault().id] });
    const accountId = server.user(EMAIL).accountId;
    expect(stored().account.accountId).toBe(accountId);
    const known = String(platform.local.read(`known:${BASE}|${accountId}`));
    expect(known).toContain(loginVault().id);
    expect(known).not.toContain("x/y");
    expect(String(platform.local.read(`known:${BASE}|${EMAIL}`))).toContain("x/y");
    await call(c, { type: "lock" });
    expect((await call(c, loginRequest())).ok).toBe(true);
  });

  it("同じメールアドレスでも account_id が違えば止め、［この端末から削除］のあとは前の下限と選択を当てずにログインし直せる", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const before = stored().account;
    const oldId = before.accountId as string;
    expect(platform.local.read(`known:${BASE}|${oldId}`)).toBeDefined();
    // アカウントを消して、同じメールアドレスで作り直したことにする（account_id が変わる）。
    server.user(EMAIL).accountId = "acct-recreated";
    const res = await call(c, loginRequest());
    expect(res.ok).toBe(true);
    expect(res.view.accountChanged).toMatchObject({ email: EMAIL });
    expect(res.view.status).not.toBe("selecting");
    // 置いているアカウントは、［この端末から削除］を選ぶまで変えない。
    expect(stored().account.accountId).toBe(oldId);

    const forgot = await forgetChanged(c);
    expect(forgot.ok).toBe(true);
    expect(forgot.view.accountChanged).toBeNull();
    expect(forgot.view.status).toBe("signedOut");
    expect(platform.local.read("account")).toBeUndefined();
    expect(platform.local.read(`known:${BASE}|${oldId}`)).toBeUndefined();
    expect(String(platform.local.read(`accounts:${BASE}`))).not.toContain(oldId);

    const again = await call(c, loginRequest());
    expect(again.ok).toBe(true);
    expect(again.view.accountChanged).toBeNull();
    expect(again.view.candidates.every((v) => !v.selected)).toBe(true);
    await call(c, { type: "select", vaultIds: [loginVault().id] });
    expect(stored().account.accountId).toBe("acct-recreated");
    expect(stored().account.sessionId).not.toBe(before.sessionId);
  });

  it("［この端末から削除］が途中で失敗しても、もう一度押すと前のアカウントの記録を消し切る", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const oldId = stored().account.accountId as string;
    server.user(EMAIL).accountId = "acct-recreated";
    expect((await call(c, loginRequest())).view.accountChanged).toMatchObject({ email: EMAIL });
    // 印を書いたあと、基準を消すところで失敗する。
    const remove = platform.local.remove.bind(platform.local);
    let failOnce = true;
    platform.local.remove = async (keys: string[]) => {
      if (failOnce) {
        failOnce = false;
        throw new Error("quota");
      }
      return remove(keys);
    };
    const failed = await forgetChanged(c);
    expect(failed.ok).toBe(false);
    expect(failed.view.accountChanged).toMatchObject({ email: EMAIL });
    expect(String(platform.local.read(`accounts:${BASE}`))).not.toContain(oldId);
    expect(stored().account.accountId).toBe(oldId);

    const retried = await forgetChanged(c);
    expect(retried.ok).toBe(true);
    expect(retried.view.accountChanged).toBeNull();
    expect(platform.local.read(`known:${BASE}|${oldId}`)).toBeUndefined();
    expect(platform.local.read("account")).toBeUndefined();
  });

  it("ログアウトの途中で保存領域の削除に失敗しても、押し直すと保存したアカウントを消し切ってから成功にする", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const oldId = stored().account.accountId as string;
    server.user(EMAIL).accountId = "acct-recreated";
    await call(c, loginRequest());
    const remove = platform.local.remove.bind(platform.local);
    let failOnce = true;
    platform.local.remove = async (keys: string[]) => {
      if (failOnce && keys.includes("account")) {
        failOnce = false;
        throw new Error("quota");
      }
      return remove(keys);
    };
    const failed = await forgetChanged(c);
    expect(failed).toMatchObject({ ok: false, error: FORGET_CHANGED_FAILED });
    expect(failed.view.accountChanged).toMatchObject({ email: EMAIL });
    expect(stored().account.accountId).toBe(oldId);

    const retried = await forgetChanged(c);
    expect(retried.ok).toBe(true);
    expect(retried.view.accountChanged).toBeNull();
    expect(platform.local.read("account")).toBeUndefined();
    // 起動し直しても、前のアカウントは読み込まれない。
    const restarted = new Controller(fakePlatform(platform.local, platform.session));
    expect((await call(restarted, { type: "getState" })).view.email).toBeNull();
  });

  it("前の ID をほかのメールアドレスで使い続けていれば、このメールアドレスの組だけを外し、基準は残す", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const id = stored().account.accountId as string;
    // ほかの端末でメールアドレスを変え、この拡張でも新しいメールアドレスでその ID を確かめた（組が 2 つ）。
    const markersKey = `accounts:${BASE}`;
    const markers = JSON.parse(String(platform.local.read(markersKey))) as { ids: string[]; pairs: Record<string, string> };
    markers.pairs["new@example.com"] = id;
    await platform.local.set({ [markersKey]: JSON.stringify(markers) });
    // 空いた前のメールアドレスで、別のアカウントが作られた。
    server.user(EMAIL).accountId = "acct-other";
    await call(c, loginRequest());
    const res = await forgetChanged(c);
    expect(res.ok).toBe(true);
    const after = JSON.parse(String(platform.local.read(markersKey))) as { ids: string[]; pairs: Record<string, string> };
    expect(after.pairs).toEqual({ "new@example.com": id });
    expect(after.ids).toContain(id);
    expect(platform.local.read(`known:${BASE}|${id}`)).toBeDefined();
  });

  it("ポップアップが出していた対象と今の対象が違えば、消さない", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const oldId = stored().account.accountId as string;
    server.user(EMAIL).accountId = "acct-recreated";
    const res = await call(c, loginRequest());
    expect(res.view.accountChanged).toEqual({ email: EMAIL, previousId: oldId });
    const other = await call(c, { type: "forgetChangedAccount", previousId: "acct-someone-else" });
    expect(other.ok).toBe(true);
    expect(other.view.accountChanged).toEqual({ email: EMAIL, previousId: oldId });
    expect(stored().account.accountId).toBe(oldId);
    expect(String(platform.local.read(`accounts:${BASE}`))).toContain(oldId);
  });

  it("失効の記録やセッションの領域の削除で失敗しても、押し直すと失効を記録し、アクセストークンまで消し切る", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const refreshToken = stored().account.refreshToken as string;
    server.user(EMAIL).accountId = "acct-recreated";
    await call(c, loginRequest());
    // 1 回目：失効の要求を記録するところで失敗する。
    const set = platform.local.set.bind(platform.local);
    let failRevocation = true;
    platform.local.set = async (items: Record<string, unknown>) => {
      if (failRevocation && LOCAL_REVOCATIONS in items) {
        failRevocation = false;
        throw new Error("quota");
      }
      return set(items);
    };
    expect((await forgetChanged(c)).ok).toBe(false);
    expect(platform.local.read("account")).toBeDefined();
    // 2 回目：アカウントは消えたが、セッションの領域を消すところで失敗する。
    const removeSession = platform.session.remove.bind(platform.session);
    let failSession = true;
    platform.session.remove = async (keys: string[]) => {
      if (failSession && keys.includes(SESSION_ACCESS_TOKEN)) {
        failSession = false;
        throw new Error("quota");
      }
      return removeSession(keys);
    };
    vi.stubGlobal("fetch", async () => new Response(null, { status: 503 }));
    const second = await forgetChanged(c);
    expect(second.ok).toBe(false);
    expect(platform.local.read("account")).toBeUndefined();
    expect(JSON.stringify(platform.local.read(LOCAL_REVOCATIONS))).toContain(refreshToken);
    expect(platform.session.read(SESSION_ACCESS_TOKEN)).toBeDefined();
    // 3 回目：アクセストークンまで消して成功にする。
    const third = await forgetChanged(c);
    expect(third.ok).toBe(true);
    expect(third.view.accountChanged).toBeNull();
    expect(platform.session.read(SESSION_ACCESS_TOKEN)).toBeUndefined();
    vi.unstubAllGlobals();
  });

  it("2 段階認証を終えたあとに前と違うアカウントと分かったら、知らせを重ねずに止める", async () => {
    const c = new Controller(platform);
    await signIn(c);
    server.user(EMAIL).accountId = "acct-recreated";
    server.recoveryCodes.set(EMAIL, new Set(["AAAA-BBBB-CCCC-DDDD"]));
    await call(c, { type: "lock" });
    const started = await call(c, loginRequest());
    expect(started.view.status).toBe("approving");
    const res = await call(c, { type: "recoveryLogin", code: "AAAA-BBBB-CCCC-DDDD" });
    expect(res.ok).toBe(true);
    expect(res.view.accountChanged).toMatchObject({ email: EMAIL });
    expect(res.view.notices).toEqual([]);
  });

  it("この版より前にログインした拡張は、サーバが account_id を返す版なら、ロックの解除でログインし直してもらう", async () => {
    server.accountApi = false;
    const c = new Controller(platform);
    await signIn(c);
    expect(stored().account.accountId).toBeNull();
    await call(c, { type: "lock" });
    // サーバを新しい版に上げた。拡張用のセッションでは GET /account を呼べない（範囲の外）。
    server.accountApi = true;
    const res = await call(c, { type: "unlock", password: PASSWORD, secretKey: null });
    expect(res.ok).toBe(false);
    expect(res.view.status).toBe("needsLogin");
  });

  it("古いサーバでは、メールアドレスの鍵の記録で今のまま使う", async () => {
    server.accountApi = false;
    const c = new Controller(platform);
    await signIn(c);
    await call(c, { type: "lock" });
    expect((await call(c, { type: "unlock", password: PASSWORD, secretKey: null })).ok).toBe(true);
    expect(platform.local.read(`known:${BASE}|${EMAIL}`)).toBeDefined();
  });

  it("新しい版に上げて最初のログインでも、同じサーバとメールアドレスの前の記録の第 2 段の下限を当てる", async () => {
    server.accountApi = false;
    const c = new Controller(platform);
    await signIn(c);
    // 前の記録に、今より高い下限があったことにする（サーバがコストを下げた）。
    const account = stored().account;
    await platform.local.set({ account: { ...account, accountId: undefined, masterKdf: { memory_kib: 1 << 20, iterations: 9, parallelism: 4, salt: "AAAAAAAAAAAAAAAAAAAAAA" } } });
    server.accountApi = true;
    const c2 = new Controller(platform);
    const res = await call(c2, loginRequest());
    expect(res.ok).toBe(false);
    expect(res.ok === false && res.error).toMatch(/コスト/);
  });

  it("初回の同期の前に止まったら、印を残さない", async () => {
    await platform.local.set({ [`known:${BASE}|${EMAIL}`]: JSON.stringify({ v: 1, items: {} }) });
    const c = new Controller(platform);
    expect((await call(c, loginRequest())).view.status).toBe("selecting");
    // 選ぶ画面で取りやめた（初回の同期をしていない）。
    await call(c, { type: "cancelSelect" });
    expect(platform.local.read(`accounts:${BASE}`)).toBeUndefined();
  });

});

describe("復旧キーでの再設定（ADR 0018 の 6）", () => {
  const AT = 1_767_323_045_000;

  it("ポップアップや worker を閉じても通知を保持し、既読にした同じ時刻は再表示しない", async () => {
    server.accountApi = true;
    const user = server.user(EMAIL);
    user.recoveryUsedAt = AT;
    user.recoveryUsedDevice = "laptop";
    const key = `recoveryNotice:${BASE}|${user.accountId}`;
    const otherKey = `recoveryNotice:${BASE}|another-account`;
    const other = { at: AT + 1, device: null, acknowledged: true };
    // 旧版では表示しただけで数値を保存していた。
    await platform.local.set({ [key]: AT, [otherKey]: other });
    const login = await signIn(new Controller(platform));
    const notice = login.view.recoveryNotice!;
    expect(notice.text).toBe(recoveryNotice({ at: AT, device: "laptop" }));
    expect(platform.local.read(key)).toEqual({ at: AT, device: "laptop", acknowledged: false });
    expect(platform.local.read(otherKey)).toEqual(other);

    const restarted = new Controller(fakePlatform(platform.local, new FakeArea(), platform.clock));
    expect((await call(restarted, { type: "getState" })).view.recoveryNotice).toEqual(notice);
    expect((await call(restarted, { type: "lock" })).view.recoveryNotice).toEqual(notice);
    const ack = { type: "acknowledgeRecoveryNotice", id: notice.id } as const;
    expect(await call(restarted, ack)).toMatchObject({ ok: true, acknowledgedRecoveryNotice: true, view: { recoveryNotice: null } });
    expect(platform.local.read(key)).toEqual({ at: AT, device: null, acknowledged: true });

    const reopened = new Controller(fakePlatform(platform.local, new FakeArea(), platform.clock));
    expect((await call(reopened, { type: "getState" })).view.recoveryNotice).toBeNull();
    await call(reopened, { type: "logout" });
    const relogged = new Controller(platform);
    expect((await signIn(relogged)).view.recoveryNotice).toBeNull();

    user.recoveryUsedAt = AT + 60_000;
    user.recoveryUsedDevice = null;
    await call(relogged, { type: "logout" });
    const c = new Controller(platform);
    const next = (await signIn(c)).view.recoveryNotice!;
    expect(next.id).not.toBe(notice.id);
    expect(next.text).toBe(recoveryNotice({ at: AT + 60_000, device: null }));
    expect((await call(c, ack)).view.recoveryNotice).toEqual(next);
  });

  it("旧版が時刻だけを保存した通知も、ログインし直さずに既読にできる", async () => {
    server.accountApi = true;
    const user = server.user(EMAIL);
    await signIn(new Controller(platform));
    const key = `recoveryNotice:${BASE}|${user.accountId}`;
    await platform.local.set({ [key]: AT });

    const c = new Controller(fakePlatform(platform.local, new FakeArea(), platform.clock));
    const notice = (await call(c, { type: "getState" })).view.recoveryNotice!;
    expect(notice.text).toBe(recoveryNotice({ at: AT, device: null }));
    expect((await call(c, { type: "acknowledgeRecoveryNotice", id: notice.id })).view.recoveryNotice).toBeNull();
    expect(platform.local.read(key)).toEqual({ at: AT, device: null, acknowledged: true });
  });

  it("セッション発行に失敗したあとで古い通知を既読にしても、新しい通知を保存したままにする", async () => {
    server.accountApi = true;
    const user = server.user(EMAIL);
    user.recoveryUsedAt = AT;
    const c = new Controller(platform);
    const old = (await signIn(c)).view.recoveryNotice!;

    user.recoveryUsedAt = AT + 60_000;
    server.failNext((method, path) => method === "POST" && path === "/api/v1/auth/extension-sessions", "server");
    expect((await call(c, loginRequest())).ok).toBe(true);
    expect((await call(c, { type: "select", vaultIds: [loginVault().id] })).ok).toBe(false);

    const res = await call(c, { type: "acknowledgeRecoveryNotice", id: old.id });
    expect(res).toMatchObject({ ok: true, acknowledgedRecoveryNotice: false });
    const newer = res.view.recoveryNotice!;
    expect(newer.id).not.toBe(old.id);
    expect(newer.text).toBe(recoveryNotice({ at: AT + 60_000, device: null }));
    const restarted = new Controller(fakePlatform(platform.local, new FakeArea(), platform.clock));
    expect((await call(restarted, { type: "getState" })).view.recoveryNotice).toEqual(newer);
  });

  it("通知を保存できなくてもログインし、次に開いたとき未読の保存を再試行する", async () => {
    server.accountApi = true;
    const user = server.user(EMAIL);
    user.recoveryUsedAt = AT;
    const key = `recoveryNotice:${BASE}|${user.accountId}`;
    const saved = platform.local.set.bind(platform.local);
    const rejected = vi.spyOn(platform.local, "set").mockImplementation(async (values) => {
      if (key in values) throw new Error("storage write failed");
      return saved(values);
    });
    const c = new Controller(platform);
    const login = await signIn(c);
    expect(login.ok).toBe(true);
    const notice = login.view.recoveryNotice!;
    expect(notice.text).toBe(recoveryNotice({ at: AT, device: null }));
    expect(platform.local.read(key)).toBeUndefined();
    rejected.mockRestore();

    expect((await call(c, { type: "getState" })).view.recoveryNotice).toEqual(notice);
    await vi.waitFor(() => expect(platform.local.read(key)).toEqual({ at: AT, device: null, acknowledged: false }));
    expect(await call(c, { type: "acknowledgeRecoveryNotice", id: notice.id })).toMatchObject({
      ok: true, acknowledgedRecoveryNotice: true, view: { recoveryNotice: null },
    });
  });

  it("既読の保存に失敗しても通知を残す", async () => {
    server.accountApi = true;
    server.user(EMAIL).recoveryUsedAt = AT;
    const c = new Controller(platform);
    const notice = (await signIn(c)).view.recoveryNotice!;
    const saved = platform.local.set.bind(platform.local);
    const rejected = vi.spyOn(platform.local, "set").mockImplementation(async (values) => {
      if (Object.keys(values).some((key) => key.startsWith("recoveryNotice:"))) throw new Error("storage write failed");
      return saved(values);
    });
    const res = await call(c, { type: "acknowledgeRecoveryNotice", id: notice.id });
    rejected.mockRestore();
    expect(res.ok).toBe(false);
    expect(res.view.recoveryNotice).toEqual(notice);
  });

  it("拡張用のセッションが復旧で失効したら、理由を出してロックする", async () => {
    const c = new Controller(platform);
    await signIn(c);
    server.sessions.get(stored().account.sessionId!)!.revokedReason = { reason: "recovery", at: AT };
    const res = await call(c, { type: "sync" });
    expect(res.ok).toBe(false);
    expect(c.status()).toBe("needsLogin");
    const notice = revokedNotice({ reason: "recovery", at: AT });
    expect(notice).toMatch(/ に、復旧キーでマスターパスワードが再設定されました。心当たりがない場合はサーバの管理者に連絡してください。$/);
    expect(c.view().notices).toEqual([notice]);
    expect(platform.session.read(SESSION_UNLOCK)).toBeUndefined();
  });

  it("リフレッシュトークンの要求でパスワードの変更による失効を受けたら、理由を出してロックする", async () => {
    const c = new Controller(platform);
    await signIn(c);
    server.sessions.get(stored().account.sessionId!)!.revokedReason = { reason: "password_changed", at: AT };
    // アクセストークンは切れている：リフレッシュの 401 から理由を読む。
    server.access.clear();
    const res = await call(c, { type: "sync" });
    expect(res.ok).toBe(false);
    expect(c.status()).toBe("needsLogin");
    const notice = revokedNotice({ reason: "password_changed", at: AT });
    expect(notice).toMatch(/ に、マスターパスワードが変更されました。ログインし直してください。$/);
    expect(c.view().notices).toEqual([notice]);
  });
});

describe("復旧キーでの再設定（1 回目のレビューの指摘）", () => {
  const AT = 1_767_323_045_000;

  it("常駐エージェントにつなぐ形でも、解錠を待たずにログインのときに知らせる", async () => {
    server.accountApi = true;
    server.user(EMAIL).recoveryUsedAt = AT;
    platform.connectNative = new FakeAgent(
      { locked: false, lockEpoch: 1, unlockGeneration: 1, policyVersion: 1, extensionVaults: [loginVault().id] },
      seeded.vaultKeys, agentPeer,
    ).connect;
    const c = new Controller(platform);
    const login = await call(c, loginRequest({ reselect: false }));
    expect(login.view.status).toBe("locked");
    expect(login.view.recoveryNotice?.text).toBe(recoveryNotice({ at: AT, device: null }));
    expect(platform.local.read(`recoveryNotice:${BASE}|${server.user(EMAIL).accountId}`)).toEqual({
      at: AT, device: null, acknowledged: false,
    });
  });

  it("裏で受け取った失効の理由は、service worker が止まっても次に開いたときに出し、ログインし直したら消す", async () => {
    const c = new Controller(platform);
    await signIn(c);
    server.sessions.get(stored().account.sessionId!)!.revokedReason = { reason: "recovery", at: AT };
    await call(c, { type: "sync" });
    // 別の service worker（止まって起き直した）。
    const restarted = new Controller(fakePlatform(platform.local, new FakeArea(), platform.clock));
    const res = await call(restarted, { type: "getState" });
    expect(res.view.status).toBe("needsLogin");
    expect(res.view.notices).toEqual([revokedNotice({ reason: "recovery", at: AT })]);

    const again = await call(restarted, loginRequest({ secretKey: null, reselect: false }));
    expect(again.view.status).toBe("unlocked");
    expect(platform.local.read("revoked")).toBeUndefined();
    const later = await call(new Controller(fakePlatform(platform.local, new FakeArea(), platform.clock)), { type: "getState" });
    expect(later.view.notices).toEqual([]);
  });

  it("ロック中にポップアップを開いたら、パスワードを聞く前にセッションの失効を確かめる", async () => {
    const c = new Controller(platform);
    await signIn(c);
    await call(c, { type: "lock" });
    server.sessions.get(stored().account.sessionId!)!.revokedReason = { reason: "password_changed", at: AT };
    // 確かめを待ってから応答する（パスワードの入力欄を出す前に）。
    const res = await call(c, { type: "getState" });
    expect(res.view.status).toBe("needsLogin");
    expect(res.view.notices).toEqual([revokedNotice({ reason: "password_changed", at: AT })]);
  });
});

describe("トークンの取り替え（ADR 0007 の 2-1）", () => {
  const isRefresh = (_: string, path: string) => path === "/api/v1/auth/refresh";
  const never = () => new Promise<void>(() => undefined);
  const plain = (status: number, body: string) => new Response(body, { status });

  /** 解錠した拡張の、アクセストークンが切れた状態から始める。 */
  async function expired(): Promise<{ c: Controller; before: string; sessionId: string }> {
    const c = new Controller(platform);
    expect((await signIn(c)).view.status).toBe("unlocked");
    await vi.waitFor(() => expect(platform.local.read(LOCAL_REVOCATIONS)).toBeUndefined());
    const { refreshToken, sessionId } = stored().account;
    server.expireAccessTokens();
    server.requests.length = 0;
    return { c, before: refreshToken!, sessionId: sessionId! };
  }

  /** リフレッシュのあとに送った、認証つきの要求（取り替えたトークンでの要求）。 */
  const sentWithNew = () => {
    const paths = server.requests.map((r) => r.path);
    return server.requests.slice(paths.lastIndexOf("/api/v1/auth/refresh") + 1).filter((r) => r.headers.Authorization);
  };

  /** セッションが続いていて、もう一度トークンが切れても使える。 */
  async function expectAlive(c: Controller, sessionId: string): Promise<void> {
    for (let i = 0; i < 2; i += 1) {
      expect(await call(c, { type: "sync" })).toMatchObject({ ok: true, view: { status: "unlocked" } });
      server.expireAccessTokens();
    }
    expect(server.sessions.get(sessionId)!.revoked).toBe(false);
    expect(stored().account.sessionId).toBe(sessionId);
  }

  it.each<[string, () => Promise<globalThis.Response>]>([
    ["通信の失敗", () => Promise.reject(new TypeError("network"))],
    ["時間切れ", () => Promise.reject(new DOMException("timeout", "TimeoutError"))],
    ["500", () => Promise.resolve(plain(500, "{}"))],
    ["429", () => Promise.resolve(plain(429, "{}"))],
    ["HTML の 502", () => Promise.resolve(plain(502, "<html></html>"))],
    ["HTML の 200", () => Promise.resolve(plain(200, "<html></html>"))],
  ])("リフレッシュが %s でも、解錠中もロック中もログインが残り、次の要求で続けられる", async (_, failure) => {
    const { c, before, sessionId } = await expired();
    const online = globalThis.fetch;
    vi.stubGlobal("fetch", (input: string, init?: RequestInit) =>
      input.endsWith("/auth/refresh") ? failure() : online(input, init),
    );
    expect(await call(c, { type: "sync" })).toMatchObject({ ok: false, error: "サーバに接続できません。", view: { status: "unlocked" } });
    expect(stored().account.refreshToken).toBe(before);
    await call(c, { type: "lock" });
    const locked = await call(c, { type: "getState" });
    expect(locked.view).toMatchObject({ status: "locked" });
    expect(locked.view.notices).not.toContain(SESSION_EXPIRED);
    vi.stubGlobal("fetch", online);
    expect((await call(c, { type: "unlock", password: PASSWORD, secretKey: null })).view.status).toBe("unlocked");
    await expectAlive(c, sessionId);
  });

  it("サーバが取り替えたあとで応答だけが失われても、続けられる", async () => {
    const { c, before, sessionId } = await expired();
    for (let i = 0; i < 2; i += 1) {
      server.failNext(isRefresh, "after");
      expect((await call(c, { type: "sync" })).ok).toBe(false);
      expect(stored().account.refreshToken).toBe(before);
    }
    await expectAlive(c, sessionId);
  });

  it("401 と失効の理由では、今までどおりログアウトにして理由を出す", async () => {
    for (const reason of [null, { reason: "password_changed" as const, at: 1_800_000_000_000 }]) {
      const { c, sessionId } = await expired();
      Object.assign(server.sessions.get(sessionId)!, { revoked: true, ...(reason && { revokedReason: reason }) });
      await call(c, { type: "sync" });
      await vi.waitFor(() => expect(c.view().status).toBe("needsLogin"));
      expect(c.view().notices).toEqual([reason ? revokedNotice(reason) : SESSION_EXPIRED]);
      expect(stored().account.refreshToken).toBeNull();
    }
  });

  it("取り替えの直後の要求が 500 でも、ログインが残る", async () => {
    const { c, before, sessionId } = await expired();
    const online = globalThis.fetch;
    let refreshed = false;
    let failed = 0;
    vi.stubGlobal("fetch", async (input: string, init?: RequestInit) => {
      if (refreshed && failed === 0) {
        failed += 1;
        return plain(500, "{}");
      }
      const res = await online(input, init);
      if (input.endsWith("/auth/refresh")) refreshed = true;
      return res;
    });
    expect((await call(c, { type: "sync" })).ok).toBe(false);
    expect(failed).toBe(1);
    expect(c.view().status).toBe("unlocked");
    expect(stored().account.refreshToken).not.toBe(before);
    await expectAlive(c, sessionId);
  });

  it("新しいトークンを保存し終えるまで、そのトークンで要求を送らない", async () => {
    const { c, before, sessionId } = await expired();
    let release = () => {};
    const gate = new Promise<void>((resolve) => (release = resolve));
    platform.local.beforeSet = (key) => (key === LOCAL_ACCOUNT ? gate : Promise.resolve());
    const syncing = call(c, { type: "sync" });
    await vi.waitFor(() => expect(server.requests.some((r) => isRefresh(r.method, r.path))).toBe(true));
    await new Promise((resolve) => setTimeout(resolve));
    expect(sentWithNew()).toEqual([]);
    expect(stored().account.refreshToken).toBe(before);
    platform.local.beforeSet = null;
    release();
    expect((await syncing).ok).toBe(true);
    expect(sentWithNew().length).toBeGreaterThan(0);
    expect(stored().account.refreshToken).not.toBe(before);
    await expectAlive(c, sessionId);
  });

  it("保存の途中のどこで service worker が止まっても、起き直して続けられる", async () => {
    for (const [area, key] of [["local", LOCAL_ACCOUNT], ["session", SESSION_ACCESS_TOKEN]] as const) {
      const { c, sessionId } = await expired();
      let writing = false;
      platform[area].beforeSet = (k) => {
        if (k !== key) return Promise.resolve();
        writing = true;
        return never();
      };
      void call(c, { type: "sync" });
      await vi.waitFor(() => expect(writing, area).toBe(true));
      expect(sentWithNew(), area).toEqual([]);
      platform[area].beforeSet = null;
      const again = new Controller(platform);
      await again.start();
      await expectAlive(again, sessionId);
      await call(again, { type: "logout" });
    }
  });

  it("保存に失敗したら、受け取ったトークンを使わずに前のトークンを残し、次の要求で続ける", async () => {
    const { c, before, sessionId } = await expired();
    platform.local.beforeSet = (key) => (key === LOCAL_ACCOUNT ? Promise.reject(new Error("quota")) : Promise.resolve());
    const res = await call(c, { type: "sync" });
    expect(res).toMatchObject({ ok: false, error: "エラーが発生しました。", view: { status: "unlocked" } });
    expect(sentWithNew()).toEqual([]);
    platform.local.beforeSet = null;
    expect(stored().account.refreshToken).toBe(before);
    await expectAlive(c, sessionId);
  });

  it("保存のあいだにログアウトしたら、トークンを書き戻さず、セッションを失効させる", async () => {
    const { c, sessionId } = await expired();
    let release = () => {};
    const gate = new Promise<void>((resolve) => (release = resolve));
    let writing = false;
    platform.local.beforeSet = (key) => {
      if (key !== LOCAL_ACCOUNT) return Promise.resolve();
      writing = true;
      return gate;
    };
    const syncing = call(c, { type: "sync" });
    await vi.waitFor(() => expect(writing).toBe(true));
    const leaving = call(c, { type: "logout" });
    release();
    await Promise.all([syncing, leaving]);
    expect(c.view().status).toBe("signedOut");
    expect(platform.local.read(LOCAL_ACCOUNT)).toBeUndefined();
    expect(platform.session.read(SESSION_ACCESS_TOKEN)).toBeUndefined();
    await vi.waitFor(() => expect(server.sessions.get(sessionId)!.revoked).toBe(true));
    await vi.waitFor(() => expect(platform.local.read(LOCAL_REVOCATIONS)).toBeUndefined());
  });

  it("失効を送る直前にほかの要求が同じトークンで取り替えていたら、失効したとみなさずに送り直す", async () => {
    const { c, before, sessionId } = await expired();
    const online = globalThis.fetch;
    let raced = false;
    vi.stubGlobal("fetch", async (input: string, init?: RequestInit) => {
      const auth = (init?.headers as Record<string, string> | undefined)?.Authorization?.replace("Bearer ", "");
      if (input.endsWith("/auth/logout") && !raced && server.access.has(auth ?? "")) {
        raced = true;
        await online(`${BASE}/api/v1/auth/refresh`, { method: "POST", body: JSON.stringify({ refresh_token: before }) });
      }
      return online(input, init);
    });
    await call(c, { type: "logout" });
    expect(raced).toBe(true);
    expect(server.sessions.get(sessionId)!.revoked).toBe(false);
    expect(platform.local.read(LOCAL_REVOCATIONS)).toHaveLength(1);
    await new Controller(platform).start();
    await vi.waitFor(() => expect(server.sessions.get(sessionId)!.revoked).toBe(true));
    await vi.waitFor(() => expect(platform.local.read(LOCAL_REVOCATIONS)).toBeUndefined());
  });
});

describe("checkpoint_begin（ADR 0020）", () => {
  it("ペアリングが無ければ要求を作らず、serk agent pair-web を案内する", async () => {
    const c = new Controller(platform);
    await signIn(c);
    const res = await call(c, { type: "checkpointBegin" });
    expect(res.ok).toBe(false);
    if (res.ok) throw new Error("ペアリングが無いのに成功した");
    expect(res.error).toContain("serk agent pair-web");
  });

  it("常駐サービスの要求を始め、返った登録画面を開く", async () => {
    server.accountApi = true;
    server.keyHierarchyV2 = true;
    const pin = {
      account_id: server.user(EMAIL).accountId,
      account_key_id: "a".repeat(32),
      version: 1,
      digest: "A".repeat(43),
    };
    server.creatorCheckpoints.set(EMAIL, pin);
    const listeners: ((m: unknown) => void)[] = [];
    const sent: unknown[] = [];
    const page = `${BASE}/setup/creator-checkpoint#request=AAAAAAAAAAAAAAAAAAAAAA`;
    platform.connectNative = () => {
      queueMicrotask(() => listeners.forEach((f) => f({
        type: "status", locked: false, lock_epoch: 1, unlock_generation: 1, policy_version: 1,
        transfer_formats: [2, 3], unlock_timeout_secs: 900,
        extension_permissions: [{ vault_id: loginVault().id, origin: BASE, account_id: server.user(EMAIL).accountId }],
      })));
      return {
        postMessage: (m: unknown) => {
          sent.push(m);
          const req = m as { id: number; type: string };
          if (req.type === "checkpoint_begin") {
            queueMicrotask(() => listeners.forEach((f) => f({ type: "result", id: req.id, ok: true, result: { page } })));
          }
        },
        onMessage: (f: (m: unknown) => void) => void listeners.push(f),
        onDisconnect: () => undefined,
        disconnect: () => undefined,
      };
    };
    const openTab = vi.fn(async () => undefined);
    platform.openTab = openTab;
    const c = new Controller(platform);
    const login = await call(c, loginRequest({ reselect: false }));
    expect(login.view.agent).toBe("connected");
    const res = await call(c, { type: "checkpointBegin" });
    expect(res.ok).toBe(true);
    expect(sent).toContainEqual({
      id: 1, type: "checkpoint_begin", checkpoint_origin: BASE,
      checkpoint_account_id: server.user(EMAIL).accountId,
      account_key_id: pin.account_key_id,
    });
    expect(openTab).toHaveBeenCalledExactlyOnceWith(page);
  });
});
