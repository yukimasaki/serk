/**
 * 鍵の階層の版 2（ADR 0017 の 1）：拡張だけで解錠する形（ADR 0014 の 2・5）で、Master Key で Account Key を
 * 開いてから選んだ Vault の Vault Key を開き、開いたら Account Key も Master Key と一緒に捨てる。
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { FakeServer } from "@web/test/fakeServer";
import { fakePlatform, type FakePlatform } from "../test/fakeChrome";
import { seedAccount, type Seeded } from "../test/seed";
import { KEY_SETTINGS_ROLLED_BACK } from "@web/vault/kdfState";
import { trackAccountKeys } from "./accountKeys";
import { ACCOUNT_KEY_UNOPENED, Controller, WRONG_PASSWORD } from "./controller";
import type { Request, Response } from "./messages";

const BASE = "http://127.0.0.1:8080";
const EMAIL = "user@example.com";
const PASSWORD = "correct horse battery staple";

let server: FakeServer;
let seeded: Seeded;
let platform: FakePlatform;

async function seed(keyHierarchy: 1 | 2): Promise<void> {
  server.kdfTarget = { memory_kib: 128, iterations: 1, parallelism: 1 };
  // 版 2 への切り替えを受け付けるサーバ（拡張は自分では切り替えない）。
  server.keyHierarchyV2 = keyHierarchy === 2;
  seeded = await seedAccount(
    BASE,
    EMAIL,
    PASSWORD,
    [
      { name: "ログイン情報", items: [{ title: "Example", username: "alice", password: "site-password-1" }] },
      { name: "本番の API キー", items: [{ title: "Prod key", username: "ops", password: "prod-secret-1" }] },
    ],
    { keyHierarchy },
  );
}

beforeEach(() => {
  server = new FakeServer();
  server.install();
  platform = fakePlatform();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

const loginVault = () => seeded.vaults[0]!;
const call = (c: Controller, req: Request): Promise<Response> => c.handle(req);
const loginRequest = (): Request => ({
  type: "login",
  serverUrl: BASE,
  email: EMAIL,
  password: PASSWORD,
  secretKey: seeded.secretKey,
  storeSecretKey: true,
  reselect: true,
});

async function signIn(c: Controller): Promise<Response> {
  const res = await call(c, loginRequest());
  expect(res.ok).toBe(true);
  return call(c, { type: "select", vaultIds: [loginVault().id] });
}

describe("鍵の階層の版 2", () => {
  it("ログインで Account Key を開いて Vault の名前を出し、選んだ Vault を開いたら Account Key も Master Key も捨てる", async () => {
    await seed(2);
    expect(server.user(EMAIL)).toMatchObject({ keyHierarchy: 2 });
    const c = new Controller(platform);
    const login = await call(c, loginRequest());
    expect(login.view.candidates.map((v) => v.name).sort()).toEqual(["ログイン情報", "本番の API キー"]);
    // 選ぶ画面のあいだは、Master Key と Account Key を持つ。
    expect(c.holdsAccountOrMasterKey()).toBe(true);

    const res = await call(c, { type: "select", vaultIds: [loginVault().id] });
    expect(res.view.status).toBe("unlocked");
    expect(res.view.items.map((i) => i.title)).toEqual(["Example"]);
    expect(c.holdsVaultKey(loginVault().id)).toBe(true);
    expect(c.holdsVaultKey(seeded.vaults[1]!.id)).toBe(false);
    expect(c.holdsAccountOrMasterKey()).toBe(false);
  });

  it("ロックの解除で Account Key を開き直し、開いたら捨てる。パスワードが違えば断る", async () => {
    await seed(2);
    const c = new Controller(platform);
    await signIn(c);
    await call(c, { type: "lock" });
    const wrong = await call(c, { type: "unlock", password: "wrong", secretKey: null });
    expect(wrong).toMatchObject({ ok: false, error: WRONG_PASSWORD });
    const ok = await call(c, { type: "unlock", password: PASSWORD, secretKey: null });
    expect(ok.view.status).toBe("unlocked");
    expect(ok.view.items.map((i) => i.title)).toEqual(["Example"]);
    expect(c.holdsAccountOrMasterKey()).toBe(false);
  });

  it("ほかの端末が Vault Key をローテーションしたら、ロックの解除で新しい鍵（Account Key で包んだもの）を開く", async () => {
    await seed(2);
    const c = new Controller(platform);
    await signIn(c);
    await seeded.other.rotate(loginVault().id);
    expect(server.vaults.get(loginVault().id)!.key_epoch).toBe(2);
    await call(c, { type: "lock" });
    const ok = await call(c, { type: "unlock", password: PASSWORD, secretKey: null });
    expect(ok.view.items.map((i) => i.title)).toEqual(["Example"]);
    expect(ok.view.vaults[0]).toMatchObject({ state: "ok" });
  });

  it("包んだ Account Key を開けなければ、ログインを失敗にする", async () => {
    await seed(2);
    server.user(EMAIL).accountKeyId = "0".repeat(32);
    const c = new Controller(platform);
    const res = await call(c, loginRequest());
    expect(res).toMatchObject({ ok: false, error: ACCOUNT_KEY_UNOPENED });
    expect(c.holdsAccountOrMasterKey()).toBe(false);
  });

  it("版 1 のアカウントは今どおり Master Key で開き、Account Key を持たない", async () => {
    await seed(1);
    expect(server.user(EMAIL)).toMatchObject({ keyHierarchy: 1 });
    const c = new Controller(platform);
    const res = await signIn(c);
    expect(res.view.items.map((i) => i.title)).toEqual(["Example"]);
    expect(c.holdsAccountOrMasterKey()).toBe(false);
  });
});

describe("版 2 で使ったあとの、版 1 の応答", () => {
  it("ロックの解除もログインも断り、控えを変えず、正しい応答に戻れば使える", async () => {
    await seed(2);
    const c = new Controller(platform);
    await signIn(c);
    await call(c, { type: "lock" });
    const saved = () => platform.local.get(["account"]).then((got) => got.account as Record<string, unknown>);
    const before = await saved();
    const user = server.user(EMAIL);
    const { keyHierarchy, accountKeyId, wrappedAccountKey } = user;
    expect(before).toMatchObject({ accountKeyId, retiredAccountKeyIds: [] });

    Object.assign(user, { keyHierarchy: 1, accountKeyId: null, wrappedAccountKey: null });
    const unlock = await call(c, { type: "unlock", password: PASSWORD, secretKey: null });
    expect(unlock).toMatchObject({ ok: false, error: KEY_SETTINGS_ROLLED_BACK });
    const relogin = await call(c, loginRequest());
    expect(relogin).toMatchObject({ ok: false, error: KEY_SETTINGS_ROLLED_BACK });
    expect(c.holdsAccountOrMasterKey()).toBe(false);
    expect(await saved()).toMatchObject({ accountKeyId, pendingAccountKeyId: null, retiredAccountKeyIds: [] });

    Object.assign(user, { keyHierarchy, accountKeyId, wrappedAccountKey });
    expect((await call(c, { type: "unlock", password: PASSWORD, secretKey: null })).view.status).toBe("unlocked");
    expect((await signIn(c)).view.items.map((i) => i.title)).toEqual(["Example"]);
  });

  /** 版 2 のアカウントでログインし、サーバが返す鍵の状態を版 1 に替える・戻す関数を返す。 */
  async function signedInV2() {
    // 版 2 を持つサーバは `GET /account` も持つ（控えは `account_id` ごとに置く）。
    server.accountApi = true;
    await seed(2);
    const user = server.user(EMAIL);
    const { keyHierarchy, accountKeyId, wrappedAccountKey } = user;
    const key = `accountKeys:${BASE}|${user.accountId}`;
    const c = new Controller(platform);
    await signIn(c);
    return {
      c, key, user,
      downgrade: () => Object.assign(user, { keyHierarchy: 1, accountKeyId: null, wrappedAccountKey: null }),
      restore: () => Object.assign(user, { keyHierarchy, accountKeyId, wrappedAccountKey }),
    };
  }

  it("ログアウトしたあとのログインでも断り、正しい応答に戻ればログインできる", async () => {
    const { c, key, downgrade, restore } = await signedInV2();
    const before = platform.local.read(key);
    await call(c, { type: "logout" });
    expect(platform.local.read("account")).toBeUndefined();
    downgrade();
    expect(await call(c, loginRequest())).toMatchObject({ ok: false, error: KEY_SETTINGS_ROLLED_BACK });
    expect(platform.local.read(key)).toEqual(before);
    restore();
    expect((await signIn(c)).view.status).toBe("unlocked");
  });

  it("アカウントの記録にだけ ID を控えていた前の版からも、起動のときに控えを移す", async () => {
    const { key, downgrade } = await signedInV2();
    await platform.local.remove([key]);
    const c = new Controller(platform);
    await c.start();
    await call(c, { type: "logout" });
    downgrade();
    expect(await call(c, loginRequest())).toMatchObject({ ok: false, error: KEY_SETTINGS_ROLLED_BACK });
  });

  it("［この端末から削除］で、前のアカウントの控えも消す", async () => {
    const { c, key, user } = await signedInV2();
    expect(platform.local.read(key)).toMatchObject({ accountKeyId: user.accountKeyId });
    const previousId = user.accountId;
    user.accountId = "acct-recreated";
    await call(c, loginRequest());
    expect((await call(c, { type: "forgetChangedAccount", previousId })).ok).toBe(true);
    expect(platform.local.read(key)).toBeUndefined();
  });

  it("今の ID が無く、捨てた ID か保留の ID だけがあっても断る。控えが無ければ受け付ける", () => {
    const v1 = { generation: 1, kdf: null, account: null };
    const none = { accountKeyId: null, pendingAccountKeyId: null, retiredAccountKeyIds: [] };
    for (const ids of [{ accountKeyId: "a" }, { pendingAccountKeyId: "a" }, { retiredAccountKeyIds: ["a"] }]) {
      expect(trackAccountKeys({ ...none, ...ids }, v1)).toBeNull();
    }
    for (const previous of [null, {}, none]) expect(trackAccountKeys(previous, v1)).toEqual(none);
  });
});

describe("Account Key の作り直し（ADR 0019）", () => {
  const savedAccount = () => platform.local.get(["account"]).then((got) => got.account as Record<string, unknown>);

  it("作り直しのあいだは、Vault ごとに今か保留の Account Key を選んで開く", async () => {
    await seed(2);
    const pending = await seeded.other.beginAccountKeyRotation();
    await seeded.other.rotate(loginVault().id);
    expect(server.vaults.get(loginVault().id)!.account_key_id).toBe(pending);
    expect(server.vaults.get(seeded.vaults[1]!.id)!.account_key_id).not.toBe(pending);

    const c = new Controller(platform);
    const login = await call(c, loginRequest());
    expect(login.view.candidates.map((v) => v.name).sort()).toEqual(["ログイン情報", "本番の API キー"]);
    const res = await call(c, { type: "select", vaultIds: seeded.vaults.map((v) => v.id) });
    expect(res.view.items.map((i) => i.title).sort()).toEqual(["Example", "Prod key"]);
    expect(c.holdsAccountOrMasterKey()).toBe(false);
    expect(await savedAccount()).toMatchObject({ pendingAccountKeyId: pending });
  });

  it("作り直しのあとのアカウントを開き、捨てた古い Account Key を出し直されても受け付けない", async () => {
    await seed(2);
    const user = server.user(EMAIL);
    const old = { id: user.accountKeyId!, wrapped: user.wrappedAccountKey! };
    const c = new Controller(platform);
    await signIn(c);
    expect(await savedAccount()).toMatchObject({ accountKeyId: old.id, pendingAccountKeyId: null });

    const next = await seeded.other.beginAccountKeyRotation();
    for (const v of seeded.vaults) await seeded.other.rotate(v.id);
    await seeded.other.finalizeAccountKeyRotation();
    expect(user.accountKeyId).toBe(next);

    // 始めたときに拡張用のセッションも失効したので、ログインし直す。
    const res = await signIn(c);
    expect(res.view.items.map((i) => i.title)).toEqual(["Example"]);
    expect(await savedAccount()).toMatchObject({ accountKeyId: next, retiredAccountKeyIds: [old.id] });
    await call(c, { type: "lock" });
    expect((await call(c, { type: "unlock", password: PASSWORD, secretKey: null })).view.status).toBe("unlocked");

    // サーバが古い Account Key（ID とラップ）を新しい世代として出し直す。
    Object.assign(user, { accountKeyId: old.id, wrappedAccountKey: old.wrapped, masterGeneration: user.masterGeneration + 1 });
    await call(c, { type: "lock" });
    const unlock = await call(c, { type: "unlock", password: PASSWORD, secretKey: null });
    expect(unlock).toMatchObject({ ok: false, error: KEY_SETTINGS_ROLLED_BACK });
    const relogin = await call(c, loginRequest());
    expect(relogin).toMatchObject({ ok: false, error: KEY_SETTINGS_ROLLED_BACK });
    expect(c.holdsAccountOrMasterKey()).toBe(false);
  });

  it("捨てた古い Account Key の出し直しは、ログアウトしたあとのログインでも受け付けない", async () => {
    server.accountApi = true;
    await seed(2);
    const user = server.user(EMAIL);
    const old = { accountKeyId: user.accountKeyId, wrappedAccountKey: user.wrappedAccountKey };
    const c = new Controller(platform);
    await signIn(c);
    await seeded.other.beginAccountKeyRotation();
    for (const v of seeded.vaults) await seeded.other.rotate(v.id);
    await seeded.other.finalizeAccountKeyRotation();
    await signIn(c);
    await call(c, { type: "logout" });

    Object.assign(user, old);
    expect(await call(c, loginRequest())).toMatchObject({ ok: false, error: KEY_SETTINGS_ROLLED_BACK });
  });

  it("取りやめた保留の Account Key を、サーバが出し直しても受け付けない", async () => {
    await seed(2);
    const user = server.user(EMAIL);
    const pending = await seeded.other.beginAccountKeyRotation();
    const wrapped = user.pendingWrappedAccountKey!;
    const c = new Controller(platform);
    await signIn(c);
    expect(await savedAccount()).toMatchObject({ pendingAccountKeyId: pending });

    await seeded.other.abortAccountKeyRotation();
    await call(c, { type: "lock" });
    expect((await call(c, { type: "unlock", password: PASSWORD, secretKey: null })).view.status).toBe("unlocked");
    expect(await savedAccount()).toMatchObject({ pendingAccountKeyId: null, retiredAccountKeyIds: [pending] });

    Object.assign(user, { pendingAccountKeyId: pending, pendingWrappedAccountKey: wrapped });
    await call(c, { type: "lock" });
    const unlock = await call(c, { type: "unlock", password: PASSWORD, secretKey: null });
    expect(unlock).toMatchObject({ ok: false, error: KEY_SETTINGS_ROLLED_BACK });
  });
});
